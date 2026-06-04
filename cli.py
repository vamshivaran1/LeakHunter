#!/usr/bin/env python3
"""
LeakHunter — command-line pipeline.

Given a list of target domains, collect known/archived URLs via
waybackurls + gau (or native fallback), filter to JavaScript files,
fetch and analyze each one, then emit JSON + an HTML report and a
terminal summary.

Examples
--------
  # One domain, auto backend (uses installed waybackurls/gau if present)
  python cli.py -d example.com

  # A file with one domain per line, force native collection
  python cli.py -l targets.txt -m native -o ./out

  # Analyze JS URLs directly (skip collection), like the reference tool
  python cli.py -uf js_urls.txt

  # Single JS file URL
  python cli.py -u https://example.com/app.js
"""

from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import requests

import collector
import infoscan
import report
from analyzer import JavaScriptAnalyzer
from collector import collect_for_domains, normalize_domain

try:
    from colorama import Fore, Style, init as _cinit
    _cinit()
except Exception:  # noqa: BLE001
    class _D:
        def __getattr__(self, _):
            return ""
    Fore = Style = _D()


def _read_lines(path: str):
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]


def _log(msg: str, quiet: bool):
    if not quiet:
        print(f"{Fore.CYAN}[*]{Style.RESET_ALL} {msg}", file=sys.stderr)


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="leakhunter",
        description="Collect JS via waybackurls/gau and analyze it for secrets & vulns.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    src = p.add_argument_group("targets")
    src.add_argument("-d", "--domain", action="append", default=[], help="target domain (repeatable)")
    src.add_argument("-l", "--list", help="file with one domain per line")
    src.add_argument("-u", "--url", action="append", default=[], help="analyze a JS URL directly (repeatable)")
    src.add_argument("-uf", "--url-list", help="file with one JS URL per line to analyze directly")

    col = p.add_argument_group("collection")
    col.add_argument("-m", "--mode", choices=["auto", "binaries", "native"], default="auto",
                     help="URL collection backend (default: auto)")
    col.add_argument("--providers", default="wayback,commoncrawl,otx",
                     help="native providers (comma list): wayback,commoncrawl,otx")
    col.add_argument("--no-subs", action="store_true", help="do not include subdomains")
    col.add_argument("--collect-workers", type=int, default=5, help="parallel domains during collection")
    col.add_argument("--crawl", action="store_true",
                     help="ALSO live-crawl the target's pages for JS (active; sends requests to target)")
    col.add_argument("--crawl-pages", type=int, default=40, help="max pages per domain to crawl (default 40)")
    col.add_argument("--crawl-depth", type=int, default=2, help="max crawl link depth (default 2)")
    col.add_argument("--infoscan", action=argparse.BooleanOptionalAction, default=True,
                     help="active info-disclosure scan of each domain "
                          "(.git/.env/backups/debug pages/errors/headers/TRACE). Default on; "
                          "use --no-infoscan to disable. ACTIVE: sends requests to the target.")
    col.add_argument("--infoscan-timeout", type=int, default=10, help="per-request timeout for info-disclosure scan")

    an = p.add_argument_group("analysis")
    an.add_argument("-t", "--threads", type=int, default=12, help="JS fetch/analyze threads")
    an.add_argument("--timeout", type=int, default=25, help="per-file fetch timeout (s)")
    an.add_argument("--context", type=int, default=3, help="context lines around each finding")
    an.add_argument("--no-mask", action="store_true", help="show full secret values (default: masked)")
    an.add_argument("--all-files", action="store_true",
                    help="include files with zero findings in the report")
    an.add_argument("--max-urls", type=int, default=0, help="cap number of JS URLs analyzed (0=all)")
    an.add_argument("--no-expand", action="store_true",
                    help="do not expand HTML page URLs into the JS files they reference")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--output", default="leakhunter-output", help="output directory")
    out.add_argument("--formats", default="json,html", help="report formats: json,html")
    out.add_argument("--save-urls", action="store_true", help="also write collected JS URL lists")
    out.add_argument("-q", "--quiet", action="store_true", help="reduce stderr logging")
    return p.parse_args(argv)


def gather_domains(args):
    domains = list(args.domain)
    if args.list:
        domains += _read_lines(args.list)
    return [d for d in dict.fromkeys(normalize_domain(x) for x in domains) if d]


def gather_direct_urls(args):
    urls = list(args.url)
    if args.url_list:
        urls += _read_lines(args.url_list)
    return [u for u in dict.fromkeys(urls) if u]


def analyze_urls(urls, analyzer: JavaScriptAnalyzer, threads: int, timeout: int,
                 quiet: bool, expand: bool = True, crawl: bool = False,
                 crawl_pages: int = 20, crawl_depth: int = 2):
    """Analyze URLs. If `expand`, an HTML page URL is expanded into the JS it
    references; with `crawl`, JS is gathered across crawled in-scope pages.
    Already-`.js` URLs are analyzed directly. De-dupes by URL."""
    results, seen = [], set()
    session = requests.Session()
    session.headers.update({"User-Agent": collector.DEFAULT_UA})
    total = len(urls)
    done = 0

    def work(u):
        if expand:
            return collector.analyze_target(u, analyzer, session=session, timeout=timeout,
                                            crawl=crawl, crawl_pages=crawl_pages,
                                            crawl_depth=crawl_depth)
        return [analyzer.analyze_url(u, timeout=timeout, session=session)]

    with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futs = {ex.submit(work, u): u for u in urls}
        for fut in as_completed(futs):
            done += 1
            try:
                batch = fut.result()
            except Exception as exc:  # noqa: BLE001
                from analyzer import AnalysisResult
                r = AnalysisResult(url=futs[fut], source="url")
                r.errors.append(str(exc)[:160])
                batch = [r]
            for r in batch:
                if r.url in seen:
                    continue
                seen.add(r.url)
                results.append(r)
            if not quiet and (done % 10 == 0 or done == total):
                print(f"\r{Fore.CYAN}[*]{Style.RESET_ALL} fetched {done}/{total} "
                      f"({len(results)} files)", end="", file=sys.stderr, flush=True)
    if not quiet:
        print("", file=sys.stderr)
    return results


def main(argv=None):
    args = parse_args(argv)
    os.makedirs(args.output, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    analyzer = JavaScriptAnalyzer(context_lines=args.context, mask=not args.no_mask)
    providers = [p.strip() for p in args.providers.split(",") if p.strip()]

    domains = gather_domains(args)
    direct_urls = gather_direct_urls(args)
    if not domains and not direct_urls:
        print("error: provide -d/-l domains or -u/-uf JS URLs", file=sys.stderr)
        return 2

    js_urls = list(direct_urls)
    collection_payload = []

    if domains:
        bins = collector.available_binaries()
        mode_note = f"mode={args.mode}"
        if args.mode in ("auto", "binaries"):
            mode_note += f" (binaries on PATH: {', '.join(bins) or 'none'})"
        if args.crawl:
            mode_note += " +live-crawl"
        _log(f"Collecting URLs for {len(domains)} domain(s); {mode_note}", args.quiet)

        col_results = collect_for_domains(
            domains, mode=args.mode, providers=providers,
            subs=not args.no_subs, workers=args.collect_workers,
            crawl=args.crawl, crawl_pages=args.crawl_pages, crawl_depth=args.crawl_depth,
            log=lambda m: _log(m, args.quiet),
        )
        for c in col_results:
            collection_payload.append({
                "domain": c.domain,
                "total_urls": len(c.all_urls),
                "js_urls": len(c.js_urls),
                "backends": c.backends_used,
                "error": c.error,
            })
            js_urls.extend(sorted(c.js_urls))
            if args.save_urls and c.js_urls:
                with open(os.path.join(args.output, f"jsurls-{c.domain}.txt"),
                          "w", encoding="utf-8") as fh:
                    fh.write("\n".join(sorted(c.js_urls)))

    # Dedupe JS URLs across all sources.
    js_urls = list(dict.fromkeys(js_urls))
    if args.max_urls and len(js_urls) > args.max_urls:
        _log(f"capping {len(js_urls)} -> {args.max_urls} JS URLs", args.quiet)
        js_urls = js_urls[: args.max_urls]

    if direct_urls and not domains:
        collection_payload.append({
            "domain": "(direct URLs)", "total_urls": len(direct_urls),
            "js_urls": len(js_urls), "backends": ["direct"], "error": None,
        })

    if not js_urls:
        _log("no JavaScript URLs found to analyze", args.quiet)

    _log(f"Analyzing {len(js_urls)} JS file(s) with {args.threads} threads", args.quiet)
    results = analyze_urls(js_urls, analyzer, args.threads, args.timeout, args.quiet,
                           expand=not args.no_expand, crawl=args.crawl,
                           crawl_pages=args.crawl_pages, crawl_depth=args.crawl_depth)

    # Active information-disclosure scan of each domain (on by default).
    if domains and args.infoscan:
        _log(f"Info-disclosure scan of {len(domains)} domain(s) "
             "(.git/.env/backups/debug/errors/headers/TRACE) …", args.quiet)
        host_results = infoscan.scan_domains(
            domains, analyzer=analyzer, timeout=args.infoscan_timeout,
            workers=min(4, len(domains)), log=lambda m: _log(m, args.quiet))
        results.extend(host_results)

    result_dicts = [r.to_dict() for r in results]
    if not args.all_files:
        result_dicts = [r for r in result_dicts if _has_findings(r)]

    payload = report.build_payload(collection_payload, result_dicts, args.mode)
    # also keep the full analyzed count even if filtered for display
    payload["stats"]["analyzed"] = len(results)

    formats = {f.strip().lower() for f in args.formats.split(",") if f.strip()}
    output_files = {}
    if "json" in formats:
        jp = os.path.join(args.output, f"report-{stamp}.json")
        report.write_json(payload, jp)
        output_files["JSON"] = jp
    if "html" in formats:
        hp = os.path.join(args.output, f"report-{stamp}.html")
        with open(hp, "w", encoding="utf-8") as fh:
            fh.write(report.generate_html_report(payload))
        output_files["HTML"] = hp
    payload["output_files"] = output_files

    report.print_terminal_summary(payload)
    return 0


def _has_findings(r: dict) -> bool:
    cats = ("api_keys", "secrets_misc", "credentials", "info_disclosure",
            "xss_vulnerabilities", "xss_functions", "api_endpoints", "interesting_comments")
    if r.get("errors"):
        return True
    return any(r.get(c) for c in cats)


if __name__ == "__main__":
    raise SystemExit(main())
