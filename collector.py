#!/usr/bin/env python3
"""
URL collector for LeakHunter.

For each target domain it gathers historical/known URLs and filters them
down to JavaScript files.

Two collection backends:
  1. External binaries  -> `waybackurls` and `gau` if installed on PATH.
  2. Native Python       -> Wayback Machine CDX API, Common Crawl index,
                            and OTX AlienVault. Used as a fallback (or when
                            forced) so the tool works with no Go tooling.

Default mode is "auto": run whichever binaries exist, and if none are
available, fall back to the native providers.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable, List, Optional, Set
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

# Matches a .js path, allowing a trailing query string or fragment.
JS_RE = re.compile(r"\.(?:js|mjs|cjs)(?:[?#].*)?$", re.IGNORECASE)


# --------------------------------------------------------------------------- #
# Domain helpers
# --------------------------------------------------------------------------- #
def normalize_domain(raw: str) -> str:
    """Strip scheme/path/port/leading dots so we have a bare host."""
    raw = (raw or "").strip()
    if not raw or raw.startswith("#"):
        return ""
    if "://" in raw:
        raw = urlparse(raw).netloc or raw
    raw = raw.split("/")[0].split("@")[-1]
    raw = raw.split(":")[0]
    return raw.strip().lstrip(".").lower()


def is_js_url(url: str) -> bool:
    if not url:
        return False
    path = urlsplit(url).path
    return bool(JS_RE.search(path)) or bool(JS_RE.search(url))


def canonicalize(url: str) -> str:
    """Drop fragments and normalize scheme so we can dedupe sensibly."""
    try:
        s = urlsplit(url.strip())
        scheme = s.scheme or "https"
        return urlunsplit((scheme, s.netloc, s.path, s.query, ""))
    except Exception:  # noqa: BLE001
        return url.strip()


# --------------------------------------------------------------------------- #
# Live crawler (active) — fetch the target's pages and pull JS out of them
# --------------------------------------------------------------------------- #
SCRIPT_SRC_RE = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
HREF_RE = re.compile(r"<a\b[^>]*?\bhref\s*=\s*['\"]([^'\"#]+)['\"]", re.IGNORECASE)
JS_REF_RE = re.compile(r"['\"]([^'\"\s]+?\.(?:js|mjs|cjs)(?:\?[^'\"\s]*)?)['\"]", re.IGNORECASE)
_ASSET_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|pdf|zip|gz|"
    r"mp4|webm|mp3|wav|avi|json|xml|rss|txt|csv)(?:[?#]|$)", re.IGNORECASE)


def in_scope(url: str, domain: str, subs: bool = True) -> bool:
    """True if the URL's host is the domain (or a subdomain when subs=True)."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return False
    if not host:
        return False
    return host == domain or (subs and host.endswith("." + domain))


def _fetch_page(session: requests.Session, url: str, timeout: int = 12,
                max_bytes: int = 3 * 1024 * 1024):
    """GET an HTML page. Returns (html_text, final_url) or (None, None)."""
    try:
        r = session.get(url, timeout=timeout, verify=False,
                        allow_redirects=True, stream=True)
        ctype = r.headers.get("Content-Type", "").lower()
        if ctype and "html" not in ctype and "xml" not in ctype:
            r.close()
            return None, None
        chunks, total = [], 0
        for chunk in r.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            chunks.append(chunk)
            if total > max_bytes:
                break
        return b"".join(chunks).decode("utf-8", errors="ignore"), str(r.url)
    except requests.exceptions.RequestException:
        return None, None
    except Exception:  # noqa: BLE001
        return None, None


def _extract(html: str, base: str):
    """Return (js_urls, page_links) absolute-resolved from one HTML page."""
    js, links = set(), set()
    for ref in SCRIPT_SRC_RE.findall(html):       # every <script src=...>
        js.add(urljoin(base, ref.strip()))
    for ref in JS_REF_RE.findall(html):           # any "...".js reference
        js.add(urljoin(base, ref.strip()))
    for ref in HREF_RE.findall(html):             # links to crawl next
        full = urljoin(base, ref.strip())
        if full.startswith(("http://", "https://")) and not _ASSET_EXT_RE.search(full):
            links.add(full.split("#")[0])
    return js, links


def _crawl(seeds: List[str], scope_host: str, subs: bool, max_pages: int,
           max_depth: int, timeout: int, workers: int,
           session: requests.Session):
    """BFS-crawl from `seeds`, staying in scope. Returns (js_urls, pages_visited)."""
    js: Set[str] = set()
    visited: Set[str] = set()
    frontier = [(u, 0) for u in dict.fromkeys(seeds)]
    pages = 0

    while frontier and pages < max_pages:
        budget = max_pages - pages
        batch = [(u, d) for (u, d) in frontier if u not in visited][:budget]
        frontier = []
        if not batch:
            break
        with ThreadPoolExecutor(max_workers=min(workers, len(batch))) as ex:
            futs = {ex.submit(_fetch_page, session, u, timeout): (u, d) for (u, d) in batch}
            for fut in as_completed(futs):
                u, d = futs[fut]
                visited.add(u)
                pages += 1
                try:
                    html, final = fut.result()
                except Exception:  # noqa: BLE001
                    html, final = None, None
                if not html:
                    continue
                page_js, links = _extract(html, final or u)
                js |= page_js
                if d < max_depth:
                    for ln in links:
                        if ln not in visited and in_scope(ln, scope_host, subs):
                            frontier.append((ln, d + 1))
        frontier = list(dict.fromkeys(frontier))

    js_clean = {canonicalize(u) for u in js if u.startswith(("http://", "https://"))}
    return js_clean, pages


def live_crawl(domain: str, subs: bool = True, max_pages: int = 40,
               max_depth: int = 2, timeout: int = 12, workers: int = 8,
               session: Optional[requests.Session] = None,
               log=lambda *_a, **_k: None) -> Set[str]:
    """
    Actively crawl the target from its root pages, collecting every JS URL
    referenced via <script src> or a .js reference. Following links is limited
    to in-scope HTML pages and capped by max_pages / max_depth.
    """
    s = session or _session()
    seeds = [f"https://{domain}/", f"http://{domain}/"]
    if subs:
        seeds.append(f"https://www.{domain}/")
    js, pages = _crawl(seeds, domain, subs, max_pages, max_depth, timeout, workers, s)
    log(f"[{domain}] crawl: visited {pages} page(s), {len(js)} JS ref(s)")
    return js


# --------------------------------------------------------------------------- #
# Backend availability
# --------------------------------------------------------------------------- #
def have_binary(name: str) -> bool:
    return shutil.which(name) is not None


def available_binaries() -> List[str]:
    return [b for b in ("waybackurls", "gau") if have_binary(b)]


# --------------------------------------------------------------------------- #
# External binaries
# --------------------------------------------------------------------------- #
def _run_binary(cmd: List[str], domain: str, timeout: int) -> Set[str]:
    out: Set[str] = set()
    try:
        proc = subprocess.run(
            cmd,
            input=(domain + "\n").encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
        for line in proc.stdout.decode("utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line:
                out.add(line)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        pass
    return out


def run_waybackurls(domain: str, timeout: int = 120, subs: bool = True) -> Set[str]:
    cmd = ["waybackurls"]
    if not subs:
        cmd.append("-no-subs")
    return _run_binary(cmd, domain, timeout)


def run_gau(domain: str, timeout: int = 180, subs: bool = True) -> Set[str]:
    cmd = ["gau", "--threads", "5"]
    if subs:
        cmd.append("--subs")
    return _run_binary(cmd, domain, timeout)


# --------------------------------------------------------------------------- #
# Native providers (no external tooling required)
# --------------------------------------------------------------------------- #
def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": DEFAULT_UA})
    return s


def native_wayback(domain: str, subs: bool = True, timeout: int = 60,
                   session: Optional[requests.Session] = None) -> Set[str]:
    """Wayback Machine CDX API."""
    s = session or _session()
    host = f"*.{domain}/*" if subs else f"{domain}/*"
    url = ("http://web.archive.org/cdx/search/cdx"
           f"?url={host}&output=json&collapse=urlkey&fl=original&limit=200000")
    out: Set[str] = set()
    try:
        r = s.get(url, timeout=timeout, verify=False)
        r.raise_for_status()
        data = r.json()
        for row in data[1:] if data and isinstance(data[0], list) else data:
            if row:
                out.add(row[0] if isinstance(row, list) else row)
    except Exception:  # noqa: BLE001
        pass
    return out


def native_commoncrawl(domain: str, subs: bool = True, timeout: int = 60,
                       index: str = "CC-MAIN-2024-33",
                       session: Optional[requests.Session] = None) -> Set[str]:
    """Common Crawl URL index (most recent stable index by default)."""
    s = session or _session()
    host = f"*.{domain}" if subs else domain
    url = f"https://index.commoncrawl.org/{index}-index?url={host}/*&output=json"
    out: Set[str] = set()
    try:
        r = s.get(url, timeout=timeout, verify=False, stream=True)
        if r.status_code != 200:
            return out
        for line in r.iter_lines():
            if not line:
                continue
            try:
                rec = json.loads(line)
                if rec.get("url"):
                    out.add(rec["url"])
            except json.JSONDecodeError:
                continue
    except Exception:  # noqa: BLE001
        pass
    return out


def native_otx(domain: str, timeout: int = 60,
               session: Optional[requests.Session] = None) -> Set[str]:
    """AlienVault OTX passive URL list."""
    s = session or _session()
    out: Set[str] = set()
    page = 1
    try:
        while page <= 25:
            url = (f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}"
                   f"/url_list?limit=500&page={page}")
            r = s.get(url, timeout=timeout, verify=False)
            if r.status_code != 200:
                break
            data = r.json()
            for entry in data.get("url_list", []):
                u = entry.get("url")
                if u:
                    out.add(u)
            if not data.get("has_next"):
                break
            page += 1
    except Exception:  # noqa: BLE001
        pass
    return out


NATIVE_PROVIDERS = {
    "wayback": native_wayback,
    "commoncrawl": native_commoncrawl,
    "otx": native_otx,
}


def collect_native(domain: str, providers: Iterable[str], subs: bool = True,
                   timeout: int = 60) -> Set[str]:
    s = _session()
    out: Set[str] = set()
    chosen = [p for p in providers if p in NATIVE_PROVIDERS]
    with ThreadPoolExecutor(max_workers=max(1, len(chosen))) as ex:
        futs = {}
        for p in chosen:
            fn = NATIVE_PROVIDERS[p]
            if p == "otx":
                futs[ex.submit(fn, domain, timeout, s)] = p
            else:
                futs[ex.submit(fn, domain, subs, timeout, s)] = p
        for fut in as_completed(futs):
            try:
                out |= fut.result()
            except Exception:  # noqa: BLE001
                pass
    return out


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
class CollectionResult:
    def __init__(self, domain: str):
        self.domain = domain
        self.all_urls: Set[str] = set()
        self.js_urls: Set[str] = set()
        self.backends_used: List[str] = []
        self.error: Optional[str] = None


def collect_for_domain(domain: str, mode: str = "auto",
                       providers: Optional[List[str]] = None,
                       subs: bool = True, bin_timeout: int = 120,
                       native_timeout: int = 60,
                       crawl: bool = False, crawl_pages: int = 40,
                       crawl_depth: int = 2,
                       log=lambda *_a, **_k: None) -> CollectionResult:
    """
    mode (passive sources):
      "auto"     -> binaries if present, else native fallback
      "binaries" -> only waybackurls/gau
      "native"   -> only native providers

    crawl=True additionally runs an ACTIVE live crawl of the target's pages
    (this sends requests directly to the target) and merges any JS it finds.
    """
    domain = normalize_domain(domain)
    res = CollectionResult(domain)
    if not domain:
        res.error = "invalid domain"
        return res

    providers = ["wayback", "commoncrawl", "otx"] if providers is None else providers
    bins = available_binaries()

    use_binaries = mode == "binaries" or (mode == "auto" and bins)
    if use_binaries:
        if "waybackurls" in bins:
            log(f"[{domain}] waybackurls …")
            res.all_urls |= run_waybackurls(domain, timeout=bin_timeout, subs=subs)
            res.backends_used.append("waybackurls")
        if "gau" in bins:
            log(f"[{domain}] gau …")
            res.all_urls |= run_gau(domain, timeout=bin_timeout, subs=subs)
            res.backends_used.append("gau")
        if mode == "binaries" and not bins:
            res.error = "no waybackurls/gau binary found on PATH"

    need_native = (mode == "native") or (mode == "auto" and not bins)
    if need_native:
        log(f"[{domain}] native providers: {', '.join(providers)} …")
        res.all_urls |= collect_native(domain, providers, subs=subs, timeout=native_timeout)
        res.backends_used.extend(f"native:{p}" for p in providers)

    # Active live crawl (additive to the passive sources above).
    crawl_js: Set[str] = set()
    if crawl:
        log(f"[{domain}] live crawl (<= {crawl_pages} pages, depth <= {crawl_depth}) …")
        crawl_js = live_crawl(domain, subs=subs, max_pages=crawl_pages,
                              max_depth=crawl_depth, log=log)
        res.all_urls |= crawl_js
        res.backends_used.append("crawl")

    # Filter + dedupe to JS only. Crawl-found <script src> URLs are kept even
    # without a .js extension (they are scripts by definition).
    js = {canonicalize(u) for u in res.all_urls if is_js_url(u)}
    js |= crawl_js
    res.js_urls = js
    return res


def collect_for_domains(domains: List[str], mode: str = "auto",
                        providers: Optional[List[str]] = None,
                        subs: bool = True, workers: int = 5,
                        crawl: bool = False, crawl_pages: int = 40,
                        crawl_depth: int = 2,
                        log=lambda *_a, **_k: None) -> List[CollectionResult]:
    domains = [normalize_domain(d) for d in domains]
    domains = [d for d in dict.fromkeys(domains) if d]  # de-dupe, keep order
    results: List[CollectionResult] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = {
            ex.submit(collect_for_domain, d, mode, providers, subs,
                      crawl=crawl, crawl_pages=crawl_pages, crawl_depth=crawl_depth,
                      log=log): d
            for d in domains
        }
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception as exc:  # noqa: BLE001
                cr = CollectionResult(futs[fut])
                cr.error = str(exc)[:160]
                results.append(cr)
    # Stable order by domain.
    results.sort(key=lambda r: r.domain)
    return results


# --------------------------------------------------------------------------- #
# Single-target analysis: fetch a URL, and if it's an HTML page, also fetch &
# analyze every JS file it references.  Used by the Single/Multiple URL flows.
# --------------------------------------------------------------------------- #
def fetch_resource(session: requests.Session, url: str, timeout: int = 25,
                   max_bytes: int = 12 * 1024 * 1024):
    """GET a URL. Returns (text, content_type, final_url, error)."""
    headers = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
    try:
        r = session.get(url, headers=headers, timeout=timeout, verify=False,
                        allow_redirects=True, stream=True)
        ctype = (r.headers.get("Content-Type") or "").lower()
        chunks, total = [], 0
        for chunk in r.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            chunks.append(chunk)
            if total > max_bytes:
                break
        return b"".join(chunks).decode("utf-8", errors="ignore"), ctype, str(r.url), None
    except requests.exceptions.RequestException as exc:
        return None, "", url, str(exc)[:160]
    except Exception as exc:  # noqa: BLE001
        return None, "", url, str(exc)[:160]


def extract_js(html: str, base: str) -> set:
    """All JS URLs referenced by an HTML page (script src + .js references)."""
    js, _links = _extract(html, base)
    return {canonicalize(u) for u in js if u.startswith(("http://", "https://"))}


def _is_html(content: str, ctype: str) -> bool:
    if "html" in ctype or "xml" in ctype:
        return True
    if "javascript" in ctype or "json" in ctype:
        return False
    head = content[:4000].lower()
    return ("<html" in head) or ("<!doctype html" in head) or ("<script" in head and "<body" in head)


def analyze_target(url: str, analyzer, session: Optional[requests.Session] = None,
                   timeout: int = 25, expand: bool = True, max_js: int = 60,
                   workers: int = 12, crawl: bool = False, crawl_pages: int = 20,
                   crawl_depth: int = 2, crawl_subs: bool = False,
                   log=lambda *_a, **_k: None) -> list:
    """
    Analyze a URL. If it resolves to an HTML page (not a .js):
      * always extract & analyze the JS that page references, and
      * if `crawl`, additionally crawl in-scope pages (depth/page capped) and
        analyze the JS found across the whole site.
    Returns a list of AnalysisResult (page + one per JS file).
    """
    session = session or _session()
    content, ctype, final, err = fetch_resource(session, url, timeout)
    if err or content is None:
        r = analyzer.analyze_content("", url=url, source="url")
        r.errors.append(f"fetch failed: {err or 'no content'}")
        return [r]

    page = analyzer.analyze_content(content, url=final or url, source="url")
    results = [page]

    if expand and not is_js_url(final or url) and _is_html(content, ctype):
        start = final or url
        js_set = set(extract_js(content, start))   # JS on the given page
        if crawl:
            host = (urlsplit(start).hostname or "").lower()
            if host:
                crawl_js, pages = _crawl([start], host, crawl_subs, crawl_pages,
                                         crawl_depth, min(timeout, 12), workers, session)
                js_set |= crawl_js
                log(f"crawled {pages} page(s) from {start}; {len(js_set)} JS file(s) total")
        js_urls = sorted(js_set)[:max_js]
        if js_urls:
            log(f"analyzing {len(js_urls)} JS file(s)")
            with ThreadPoolExecutor(max_workers=min(workers, len(js_urls))) as ex:
                futs = {ex.submit(analyzer.analyze_url, u, timeout, session): u for u in js_urls}
                for fut in as_completed(futs):
                    try:
                        results.append(fut.result())
                    except Exception as exc:  # noqa: BLE001
                        rr = analyzer.analyze_content("", url=futs[fut], source="url")
                        rr.errors.append(str(exc)[:140])
                        results.append(rr)
    return results


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python collector.py <domain> [auto|binaries|native]")
        raise SystemExit(1)
    dom = sys.argv[1]
    args = sys.argv[2:]
    m = next((a for a in args if a in ("auto", "binaries", "native")), "auto")
    crawl = "--crawl" in args
    r = collect_for_domain(dom, mode=m, crawl=crawl,
                           log=lambda *a, **k: print(*a, file=sys.stderr))
    print(f"backends: {r.backends_used}")
    print(f"total urls: {len(r.all_urls)}  js urls: {len(r.js_urls)}")
    for u in sorted(r.js_urls):
        print(u)
