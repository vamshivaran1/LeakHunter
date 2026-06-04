#!/usr/bin/env python3
"""
Flask web UI for LeakHunter.

Tabs:
  - Single URL        : analyze one JS file URL
  - Multiple URLs     : analyze a pasted list of JS URLs
  - Upload File       : upload a .txt of JS URLs (or a .js file to analyze)
  - Paste Code        : paste raw JS and analyze it
  - Domain Recon      : give target domains -> waybackurls/gau collect JS -> analyze

All analysis runs server-side. Intended for authorized testing only.

Run:  python app.py   ->   http://127.0.0.1:5000
"""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from flask import Flask, Response, jsonify, render_template, request

import collector
import infoscan
import report
from analyzer import JavaScriptAnalyzer
from collector import collect_for_domains, normalize_domain

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB uploads

analyzer = JavaScriptAnalyzer()

# Web safety caps (configurable via env) so a recon run can't hang forever.
WEB_MAX_DOMAINS = int(os.environ.get("LEAKHUNTER_WEB_MAX_DOMAINS", "10"))
WEB_MAX_JS = int(os.environ.get("LEAKHUNTER_WEB_MAX_JS", "300"))
WEB_THREADS = int(os.environ.get("LEAKHUNTER_WEB_THREADS", "12"))
WEB_MAX_CRAWL_PAGES = int(os.environ.get("LEAKHUNTER_WEB_MAX_CRAWL_PAGES", "60"))


def _session():
    s = requests.Session()
    s.headers.update({"User-Agent": collector.DEFAULT_UA})
    return s


def _analyze_urls(urls, threads=WEB_THREADS, timeout=25, expand=True,
                  crawl=False, crawl_pages=20, crawl_depth=2):
    """Analyze each URL. If a URL is an HTML page, also fetch & analyze the JS
    it references (and, when crawl=True, the JS found across crawled pages).
    De-dupes results by URL and caps the total."""
    results, seen = [], set()
    session = _session()

    def work(u):
        if expand:
            return collector.analyze_target(u, analyzer, session=session,
                                            timeout=timeout, max_js=WEB_MAX_JS,
                                            crawl=crawl, crawl_pages=crawl_pages,
                                            crawl_depth=crawl_depth)
        return [analyzer.analyze_url(u, timeout=timeout, session=session)]

    with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futs = {ex.submit(work, u): u for u in urls}
        for fut in as_completed(futs):
            try:
                batch = fut.result()
            except Exception as exc:  # noqa: BLE001
                results.append({"url": futs[fut], "errors": [str(exc)[:160]],
                                "counts": {}, "highest_severity": "info"})
                continue
            for r in batch:
                d = r.to_dict()
                if d["url"] in seen:
                    continue
                seen.add(d["url"])
                results.append(d)
                if len(results) >= WEB_MAX_JS:
                    return results
    return results


@app.route("/")
def index():
    return render_template(
        "index.html",
        binaries=collector.available_binaries(),
        max_domains=WEB_MAX_DOMAINS,
        max_js=WEB_MAX_JS,
        max_crawl_pages=WEB_MAX_CRAWL_PAGES,
    )


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Analyze JS URLs, an uploaded URL list/JS file, or pasted code."""
    urls = []
    crawl, crawl_pages, crawl_depth = False, 20, 2
    # File upload path
    if "file" in request.files and request.files["file"].filename:
        f = request.files["file"]
        raw = f.read().decode("utf-8", errors="ignore")
        if f.filename.lower().endswith((".js", ".mjs", ".cjs")):
            res = analyzer.analyze_content(raw, url=f.filename, source="file")
            return jsonify({"results": [res.to_dict()]})
        urls = [ln.strip() for ln in raw.splitlines() if ln.strip()
                and not ln.strip().startswith("#")]
    else:
        data = request.get_json(silent=True) or {}
        if data.get("code"):
            res = analyzer.analyze_content(
                data["code"], url=data.get("name", "pasted.js"), source="inline")
            return jsonify({"results": [res.to_dict()]})
        if isinstance(data.get("urls"), list):
            urls = [u.strip() for u in data["urls"] if u and u.strip()]
        elif data.get("url"):
            urls = [data["url"].strip()]
        crawl = bool(data.get("crawl", False))
        crawl_pages = min(int(data.get("crawl_pages", 20) or 20), WEB_MAX_CRAWL_PAGES)
        crawl_depth = max(1, min(int(data.get("crawl_depth", 2) or 2), 3))

    urls = [u for u in dict.fromkeys(urls) if u]
    if not urls:
        return jsonify({"error": "no URLs or code provided"}), 400
    if len(urls) > WEB_MAX_JS:
        urls = urls[:WEB_MAX_JS]
    return jsonify({"results": _analyze_urls(urls, crawl=crawl,
                                             crawl_pages=crawl_pages, crawl_depth=crawl_depth)})


@app.route("/api/recon", methods=["POST"])
def api_recon():
    """Domain list -> collect JS (wayback/gau or native) -> analyze."""
    data = request.get_json(silent=True) or {}
    raw_domains = data.get("domains") or []
    if isinstance(raw_domains, str):
        raw_domains = [d for d in raw_domains.replace(",", "\n").splitlines()]
    domains = [d for d in dict.fromkeys(normalize_domain(x) for x in raw_domains) if d]
    if not domains:
        return jsonify({"error": "no valid domains"}), 400
    if len(domains) > WEB_MAX_DOMAINS:
        domains = domains[:WEB_MAX_DOMAINS]

    mode = data.get("mode", "auto")
    if mode not in ("auto", "binaries", "native"):
        mode = "auto"
    providers = data.get("providers") or ["wayback", "commoncrawl", "otx"]
    subs = bool(data.get("subs", True))
    max_js = min(int(data.get("max_js", WEB_MAX_JS) or WEB_MAX_JS), WEB_MAX_JS)
    crawl = bool(data.get("crawl", False))
    crawl_pages = min(int(data.get("crawl_pages", 40) or 40), WEB_MAX_CRAWL_PAGES)
    crawl_depth = max(1, min(int(data.get("crawl_depth", 2) or 2), 3))
    do_infoscan = bool(data.get("infoscan", False))

    col = collect_for_domains(domains, mode=mode, providers=providers,
                              subs=subs, workers=min(5, len(domains)),
                              crawl=crawl, crawl_pages=crawl_pages, crawl_depth=crawl_depth)
    collection_payload, js_urls = [], []
    for c in col:
        collection_payload.append({
            "domain": c.domain, "total_urls": len(c.all_urls),
            "js_urls": len(c.js_urls), "backends": c.backends_used, "error": c.error,
        })
        js_urls.extend(sorted(c.js_urls))
    js_urls = list(dict.fromkeys(js_urls))[:max_js]

    results = _analyze_urls(js_urls, expand=False)

    # Active info-disclosure scan of each domain (opt-in from the UI).
    if do_infoscan:
        host_objs = infoscan.scan_domains(domains, analyzer=analyzer,
                                          timeout=10, workers=min(4, len(domains)))
        results.extend(r.to_dict() for r in host_objs)

    results = [r for r in results if _has_findings(r)]
    payload = report.build_payload(collection_payload, results, mode)
    return jsonify(payload)


def _has_findings(r: dict) -> bool:
    cats = ("api_keys", "secrets_misc", "credentials", "info_disclosure",
            "xss_vulnerabilities", "xss_functions", "api_endpoints", "interesting_comments")
    return bool(r.get("errors")) or any(r.get(c) for c in cats)


@app.route("/api/report", methods=["POST"])
def api_report():
    """Render a stored scan (analyze or recon shape) as a downloadable HTML report."""
    data = request.get_json(silent=True) or {}
    inner = data.get("data") or {}
    mode = data.get("mode", "scan")
    results = inner.get("results", []) if isinstance(inner, dict) else []
    if isinstance(inner, dict) and inner.get("stats"):
        payload = dict(inner)
        payload.setdefault("mode", mode)
    else:
        payload = report.build_payload(inner.get("collection", []) if isinstance(inner, dict) else [],
                                       results, mode)
    return Response(report.generate_html_report(payload), mimetype="text/html")


@app.route("/healthz")
def healthz():
    return jsonify({"ok": True, "binaries": collector.available_binaries()})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
