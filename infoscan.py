#!/usr/bin/env python3
"""
Active information-disclosure scanner for LeakHunter.

Generalizes the classes covered by the PortSwigger "Information Disclosure"
labs to any target (it is NOT tied to those labs):

  * Source code / backup file exposure       (.bak, ~, .old, backups, db dumps)
  * Version-control exposure                  (.git, .svn, .hg)
  * Debug pages / framework info              (phpinfo, Spring Actuator, profilers)
  * Verbose errors / stack traces             (triggered + content-scanned)
  * Technology / version disclosure           (response headers)
  * HTTP TRACE / cross-site tracing           (and reflected auth headers)
  * Directory listings, internal IPs/paths    (content-scanned)

This sends requests DIRECTLY to the target — only run it against assets you
are authorized to test.
"""

from __future__ import annotations

import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import List, Optional, Tuple

import requests
import urllib3

from analyzer import AnalysisResult, JavaScriptAnalyzer

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    from collector import DEFAULT_UA
except Exception:  # noqa: BLE001
    DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")


# --------------------------------------------------------------------------- #
# Sensitive paths.  (path, label, severity, signature)
# signature: regex that must appear in the body to confirm (None = rely on
# status 200 + difference from the soft-404 baseline).
# --------------------------------------------------------------------------- #
SENSITIVE_PATHS: List[Tuple[str, str, str, Optional[str]]] = [
    # ---- version control ----
    (".git/HEAD", "Exposed .git repository (HEAD)", "high", r"ref:\s*refs/|^[0-9a-f]{40}"),
    (".git/config", "Exposed .git config", "high", r"\[core\]"),
    (".git/logs/HEAD", "Exposed .git commit history", "high", r"[0-9a-f]{40}"),
    (".gitignore", "Exposed .gitignore", "info", None),
    (".svn/entries", "Exposed .svn repository", "high", None),
    (".svn/wc.db", "Exposed .svn database", "high", None),
    (".hg/requires", "Exposed Mercurial repository", "medium", None),
    (".bzr/branch/branch.conf", "Exposed Bazaar repository", "medium", None),
    # ---- env / config / secrets ----
    (".env", "Exposed .env file", "critical", r"(?mi)^[A-Z][A-Z0-9_]+\s*="),
    (".env.local", "Exposed .env.local", "critical", r"(?mi)^[A-Z][A-Z0-9_]+\s*="),
    (".env.bak", "Exposed .env backup", "critical", r"(?mi)^[A-Z][A-Z0-9_]+\s*="),
    ("config.json", "Exposed config.json", "medium", r"[:{]"),
    ("web.config", "Exposed web.config", "medium", r"(?i)<configuration"),
    (".htaccess", "Exposed .htaccess", "medium", r"(?i)RewriteEngine|AuthType|Require"),
    ("composer.json", "Exposed composer.json", "low", r'"require"'),
    ("Dockerfile", "Exposed Dockerfile", "low", r"(?im)^FROM\s"),
    ("docker-compose.yml", "Exposed docker-compose.yml", "medium", r"(?im)^services:"),
    # ---- backups / source / dumps ----
    ("backup.zip", "Exposed backup archive", "high", None),
    ("backup.tar.gz", "Exposed backup archive", "high", None),
    ("backup.sql", "Exposed database backup", "critical", r"(?i)INSERT INTO|CREATE TABLE"),
    ("database.sql", "Exposed database dump", "critical", r"(?i)INSERT INTO|CREATE TABLE"),
    ("dump.sql", "Exposed database dump", "critical", r"(?i)INSERT INTO|CREATE TABLE"),
    ("index.php.bak", "Exposed PHP source backup", "high", r"<\?php"),
    ("index.php~", "Exposed PHP source backup", "high", r"<\?php"),
    ("config.php.bak", "Exposed PHP config backup", "high", r"<\?php"),
    ("config.php~", "Exposed PHP config backup", "high", r"<\?php"),
    ("wp-config.php.bak", "Exposed wp-config backup", "critical", r"DB_PASSWORD|<\?php"),
    ("app.js.map", "Exposed JS source map", "low", r'"sources"'),
    (".DS_Store", "Exposed .DS_Store", "low", None),
    # ---- debug / info pages ----
    ("phpinfo.php", "phpinfo() exposed", "high", r"phpinfo\(\)|PHP Version"),
    ("info.php", "phpinfo() exposed", "high", r"phpinfo\(\)|PHP Version"),
    ("cgi-bin/phpinfo.php", "phpinfo() exposed", "high", r"phpinfo\(\)|PHP Version"),
    ("server-status", "Apache server-status exposed", "medium", r"Apache Server Status"),
    ("server-info", "Apache server-info exposed", "medium", r"Apache Server Information"),
    ("actuator", "Spring Boot Actuator exposed", "high", r'"_links"'),
    ("actuator/env", "Actuator /env (config & secrets)", "critical", r"propertySources|systemProperties"),
    ("actuator/health", "Actuator /health exposed", "low", r'"status"'),
    ("actuator/heapdump", "Actuator heapdump exposed", "critical", None),
    ("_profiler/latest", "Symfony profiler exposed", "high", r"(?i)Symfony Profiler|sf-toolbar"),
    ("debug/default/view", "Yii debug panel exposed", "high", None),
    ("telescope/requests", "Laravel Telescope exposed", "high", None),
    # ---- meta (informational) ----
    ("robots.txt", "robots.txt (paths disclosure)", "info", r"(?i)Disallow:"),
    (".well-known/security.txt", "security.txt present", "info", r"(?i)Contact:"),
]

# Response headers that disclose technology/version/infrastructure.
# name -> (label, severity, predicate(value)->bool or None for always)
DISCLOSURE_HEADERS = {
    "server": ("Server version disclosure", "low", lambda v: bool(re.search(r"\d", v))),
    "x-powered-by": ("X-Powered-By technology disclosure", "low", None),
    "x-aspnet-version": ("ASP.NET version disclosure", "medium", None),
    "x-aspnetmvc-version": ("ASP.NET MVC version disclosure", "medium", None),
    "x-generator": ("X-Generator (CMS) disclosure", "low", None),
    "x-drupal-dynamic-cache": ("Drupal technology disclosure", "low", None),
    "x-debug-token": ("Symfony debug profiler enabled", "medium", None),
    "x-debug-token-link": ("Symfony profiler link exposed", "high", None),
    "via": ("Via header (proxy/infra disclosure)", "low", None),
    "x-backend-server": ("Backend server disclosure", "low", None),
    "x-served-by": ("Served-by infrastructure disclosure", "low", None),
}

# Lightweight error-triggering suffixes appended to the root.
ERROR_TRIGGERS = ["?id=%27", "?id='", "?id[]=1", "?debug=true"]


def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": DEFAULT_UA})
    return s


def _finding(label: str, severity: str, value: str, code: str = "", url: str = "") -> dict:
    return {
        "type": label, "category": "info_disclosure", "severity": severity,
        "match": value, "value": value, "line": 0,
        "code": code[:300] if code else value, "context": url,
    }


def _resolve_base(session: requests.Session, domain: str, timeout: int) -> Optional[str]:
    """Return the resolved origin root (scheme://host/) for a domain."""
    from urllib.parse import urlsplit
    for scheme in ("https", "http"):
        try:
            r = session.get(f"{scheme}://{domain}/", timeout=timeout,
                            verify=False, allow_redirects=True)
            s = urlsplit(str(r.url))
            if s.netloc:
                return f"{s.scheme}://{s.netloc}/"
        except requests.exceptions.RequestException:
            continue
    return None


def _get(session: requests.Session, url: str, timeout: int, method: str = "GET",
         max_bytes: int = 1024 * 1024):
    try:
        r = session.request(method, url, timeout=timeout, verify=False,
                            allow_redirects=False, stream=True)
        body = r.raw.read(max_bytes, decode_content=True) or b""
        text = body.decode("utf-8", errors="ignore")
        return r.status_code, dict(r.headers), text
    except requests.exceptions.RequestException:
        return None, {}, ""
    except Exception:  # noqa: BLE001
        return None, {}, ""


def _baseline(session: requests.Session, base: str, timeout: int):
    rnd = "leakhunter-not-here-" + os.urandom(5).hex()
    status, _, text = _get(session, base + rnd, timeout)
    return {"status": status, "len": len(text)}


def _header_findings(headers: dict, base: str) -> List[dict]:
    out = []
    low = {k.lower(): v for k, v in headers.items()}
    for name, (label, sev, pred) in DISCLOSURE_HEADERS.items():
        if name in low:
            val = low[name]
            if pred is None or pred(val):
                out.append(_finding(label, sev, f"{name}: {val}", url=base))
    return out


def _trace_finding(session: requests.Session, base: str, timeout: int) -> Optional[dict]:
    marker = "X-LeakHunter-Probe"
    try:
        r = session.request("TRACE", base, timeout=timeout, verify=False,
                            allow_redirects=False, headers={marker: "1"})
        if r.status_code == 200 and ("TRACE " in r.text or marker in r.text):
            return _finding("HTTP TRACE enabled (Cross-Site Tracing)", "medium",
                            "TRACE method reflects request headers", url=base)
    except requests.exceptions.RequestException:
        pass
    except Exception:  # noqa: BLE001
        pass
    return None


def _probe_path(session: requests.Session, base: str, entry, baseline, timeout: int):
    """Return (full_url, finding, body) if the path looks exposed, else None."""
    path, label, sev, sig = entry
    url = base + path
    status, headers, text = _get(session, url, timeout)
    if status != 200 or not text:
        return None
    if sig:
        if not re.search(sig, text, re.IGNORECASE | re.MULTILINE):
            return None  # signature required but absent -> not a real hit
    else:
        # No signature: guard against catch-all 200 pages.
        ctype = (headers.get("Content-Type") or headers.get("content-type") or "").lower()
        looks_like_404page = (baseline and baseline.get("status") == 200
                              and abs(len(text) - (baseline.get("len") or 0)) < 64)
        if looks_like_404page and "html" in ctype:
            return None
    snippet = text.strip().replace("\n", " ")[:200]
    return url, _finding(label, sev, path, code=snippet, url=url), text


def scan_domain(domain: str, analyzer: Optional[JavaScriptAnalyzer] = None,
                session: Optional[requests.Session] = None, timeout: int = 10,
                do_paths: bool = True, do_headers: bool = True, do_trace: bool = True,
                do_errors: bool = True, paths: Optional[list] = None,
                workers: int = 10,
                log=lambda *_a, **_k: None) -> List[AnalysisResult]:
    """Run the active info-disclosure checks against one domain."""
    analyzer = analyzer or JavaScriptAnalyzer()
    session = session or _session()
    paths = paths if paths is not None else SENSITIVE_PATHS
    results: List[AnalysisResult] = []

    base = _resolve_base(session, domain, timeout)
    if not base:
        r = AnalysisResult(url=f"http://{domain}/", source="host",
                           analysis_timestamp=datetime.now(timezone.utc).isoformat())
        r.errors.append("host unreachable")
        return [r]

    log(f"[{domain}] info-disclosure scan @ {base}")
    host = AnalysisResult(url=base, source="host",
                          analysis_timestamp=datetime.now(timezone.utc).isoformat())
    host_info: List[dict] = []

    # Root fetch -> headers + content scan (errors/debug/dir-listing/secrets).
    status, headers, rootbody = _get(session, base, timeout)
    if do_headers and headers:
        host_info += _header_findings(headers, base)
    if rootbody:
        cres = analyzer.analyze_content(rootbody, url=base, source="host")
        host_info += cres.info_disclosure
        host.api_keys += cres.api_keys
        host.secrets_misc += cres.secrets_misc
        host.credentials += cres.credentials

    # Error-trigger probes (verbose errors / stack traces).
    if do_errors:
        for trig in ERROR_TRIGGERS:
            _, _, body = _get(session, base + trig, timeout)
            if body:
                er = analyzer.analyze_content(body, url=base + trig, source="host")
                host_info += er.info_disclosure

    if do_trace:
        tf = _trace_finding(session, base, timeout)
        if tf:
            host_info.append(tf)

    # De-dupe host info findings by (type, value).
    seen, deduped = set(), []
    for f in host_info:
        key = (f["type"], f["value"][:120])
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    host.info_disclosure = deduped
    results.append(host)

    # Sensitive path probing (each accessible file becomes its own result so
    # any secrets inside it are analyzed and surfaced).
    if do_paths:
        baseline = _baseline(session, base, timeout)
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            futs = {ex.submit(_probe_path, session, base, e, baseline, timeout): e
                    for e in paths}
            for fut in as_completed(futs):
                try:
                    hit = fut.result()
                except Exception:  # noqa: BLE001
                    hit = None
                if not hit:
                    continue
                url, finding, body = hit
                fres = analyzer.analyze_content(body or "", url=url, source="host")
                # The path-exposure finding is authoritative; drop content-scan
                # findings that just repeat the same type, keep other distinct ones.
                extra = [f for f in fres.info_disclosure if f["type"] != finding["type"]]
                fres.info_disclosure = [finding] + extra
                fres.source = "host"
                results.append(fres)
                log(f"[{domain}] exposed: {finding['type']} -> {url}")

    return results


def scan_domains(domains: List[str], analyzer: Optional[JavaScriptAnalyzer] = None,
                 timeout: int = 10, workers: int = 4,
                 do_paths: bool = True, do_headers: bool = True,
                 do_trace: bool = True, do_errors: bool = True,
                 log=lambda *_a, **_k: None) -> List[AnalysisResult]:
    analyzer = analyzer or JavaScriptAnalyzer()
    out: List[AnalysisResult] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = {
            ex.submit(scan_domain, d, analyzer, None, timeout,
                      do_paths, do_headers, do_trace, do_errors, None, 10, log): d
            for d in domains
        }
        for fut in as_completed(futs):
            try:
                out.extend(fut.result())
            except Exception as exc:  # noqa: BLE001
                r = AnalysisResult(url=futs[fut], source="host")
                r.errors.append(str(exc)[:160])
                out.append(r)
    return out


if __name__ == "__main__":
    import json
    import sys
    if len(sys.argv) < 2:
        print("usage: python infoscan.py <domain>")
        raise SystemExit(1)
    rs = scan_domain(sys.argv[1], log=lambda *a, **k: print(*a, file=sys.stderr))
    for r in rs:
        d = r.to_dict()
        if d.get("info_disclosure") or d.get("api_keys") or d.get("secrets_misc"):
            print(json.dumps({"url": d["url"], "highest": d["highest_severity"],
                              "info_disclosure": d["info_disclosure"]}, indent=2))
