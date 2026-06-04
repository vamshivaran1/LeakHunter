#!/usr/bin/env python3
"""
Reporting for LeakHunter: JSON output, a self-contained
dark-themed HTML report, and a colorized terminal summary.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any, Dict, List

try:
    from colorama import Fore, Style, init as _cinit
    _cinit()
    _COLOR = True
except Exception:  # noqa: BLE001
    _COLOR = False

    class _Dummy:
        def __getattr__(self, _):
            return ""

    Fore = Style = _Dummy()  # type: ignore

SEV_COLORS = {
    "critical": "#fb3b6f",
    "high": "#ff8a3d",
    "medium": "#f5c542",
    "low": "#27d3a0",
    "info": "#7e8aa3",
}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

CATEGORY_TITLES = {
    "api_keys": "API Keys & Tokens",
    "secrets_misc": "Other Secrets",
    "credentials": "Credentials",
    "info_disclosure": "Information Disclosure",
    "xss_vulnerabilities": "XSS Sinks",
    "xss_functions": "XSS-prone Functions",
    "api_endpoints": "API Endpoints",
    "parameters": "Parameters",
    "paths_directories": "Paths & Files",
    "emails": "Emails",
    "interesting_comments": "Comments",
}
# Order categories by signal value in the report.
CATEGORY_ORDER = [
    "api_keys", "secrets_misc", "credentials", "info_disclosure",
    "xss_vulnerabilities", "xss_functions", "api_endpoints", "parameters",
    "paths_directories", "emails", "interesting_comments",
]


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #
def write_json(payload: Dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# Terminal summary
# --------------------------------------------------------------------------- #
def _c(text: str, color: str) -> str:
    return f"{color}{text}{Style.RESET_ALL}" if _COLOR else text


def print_terminal_summary(payload: Dict[str, Any]) -> None:
    stats = payload.get("stats", {})
    print()
    print(_c("=" * 64, Fore.CYAN))
    print(_c("  LeakHunter — Summary", Fore.CYAN + Style.BRIGHT))
    print(_c("=" * 64, Fore.CYAN))
    print(f"  Domains scanned : {stats.get('domains', 0)}")
    print(f"  JS URLs found   : {stats.get('js_urls', 0)}")
    print(f"  JS analyzed     : {stats.get('analyzed', 0)}")
    print(f"  Fetch errors    : {stats.get('errors', 0)}")

    by_sev = stats.get("findings_by_severity", {})
    print("\n  Findings by severity:")
    for sev in SEV_ORDER:
        n = by_sev.get(sev, 0)
        if n:
            color = {
                "critical": Fore.RED + Style.BRIGHT,
                "high": Fore.RED,
                "medium": Fore.YELLOW,
                "low": Fore.GREEN,
                "info": Fore.WHITE,
            }.get(sev, Fore.WHITE)
            print(f"    {_c(sev.upper().ljust(9), color)} {n}")

    # Show the highest-value hits (secrets/creds) inline.
    hot = []
    for res in payload.get("results", []):
        for cat in ("api_keys", "secrets_misc", "credentials"):
            for f in res.get(cat, []):
                hot.append((f.get("severity", "info"), f.get("type"), f.get("value"), res.get("url")))
    if hot:
        hot.sort(key=lambda x: SEV_ORDER.index(x[0]) if x[0] in SEV_ORDER else 99)
        print(_c("\n  Top secret/credential hits:", Fore.MAGENTA + Style.BRIGHT))
        for sev, typ, val, url in hot[:25]:
            color = Fore.RED + Style.BRIGHT if sev in ("critical", "high") else Fore.YELLOW
            print(f"    {_c('['+sev.upper()+']', color)} {typ}: {val}")
            print(f"        {_c(url, Fore.BLUE)}")
    print(_c("=" * 64, Fore.CYAN))
    if payload.get("output_files"):
        for label, p in payload["output_files"].items():
            print(f"  {label:<12}: {p}")
        print(_c("=" * 64, Fore.CYAN))


# --------------------------------------------------------------------------- #
# HTML report
# --------------------------------------------------------------------------- #
def _badge(sev: str) -> str:
    color = SEV_COLORS.get(sev, "#8c8c8c")
    return (f'<span class="sev" style="background:{color}22;color:{color};'
            f'border:1px solid {color}55">{html.escape(sev.upper())}</span>')


def _finding_row(f: Dict[str, Any]) -> str:
    sev = f.get("severity", "info")
    code = html.escape(f.get("code", "") or "")
    ctx = html.escape(f.get("context", "") or "")
    return f"""
      <div class="finding" data-sev="{html.escape(sev)}">
        <div class="finding-head">
          {_badge(sev)}
          <span class="ftype">{html.escape(f.get('type',''))}</span>
          <span class="fval">{html.escape(str(f.get('value','')))}</span>
          <span class="fline">L{f.get('line','?')}</span>
        </div>
        <details class="fcode">
          <summary>show code</summary>
          <pre class="code-line">{code}</pre>
          <pre class="code-ctx">{ctx}</pre>
        </details>
      </div>"""


def _file_card(res: Dict[str, Any]) -> str:
    counts = res.get("counts", {})
    sev = res.get("highest_severity", "info")
    url = html.escape(res.get("url", ""))
    blocks = []
    for cat in CATEGORY_ORDER:
        items = res.get(cat, [])
        if not items:
            continue
        rows = "".join(_finding_row(f) for f in items)
        blocks.append(f"""
        <div class="cat">
          <h4>{html.escape(CATEGORY_TITLES.get(cat, cat))} <span class="cnt">{len(items)}</span></h4>
          {rows}
        </div>""")
    if res.get("errors"):
        blocks.append('<div class="cat err">⚠ ' +
                      html.escape("; ".join(res["errors"])) + "</div>")
    body = "".join(blocks) or '<div class="empty">No findings.</div>'
    chips = " ".join(
        f'<span class="chip">{html.escape(CATEGORY_TITLES.get(k,k))}: {v}</span>'
        for k, v in counts.items() if v
    )
    return f"""
    <div class="card" data-sev="{html.escape(sev)}">
      <div class="card-head" onclick="this.parentElement.classList.toggle('open')">
        {_badge(sev)}
        <a class="url" href="{url}" target="_blank" rel="noopener">{url}</a>
        <span class="toggle">▾</span>
      </div>
      <div class="chips">{chips}</div>
      <div class="card-body">{body}</div>
    </div>"""


def generate_html_report(payload: Dict[str, Any]) -> str:
    stats = payload.get("stats", {})
    by_sev = stats.get("findings_by_severity", {})
    generated = payload.get("generated_at", datetime.now(timezone.utc).isoformat())

    # Cards sorted by highest severity, then by total findings.
    results = sorted(
        payload.get("results", []),
        key=lambda r: (SEV_ORDER.index(r.get("highest_severity", "info"))
                       if r.get("highest_severity", "info") in SEV_ORDER else 99,
                       -sum(v for k, v in r.get("counts", {}).items())),
    )
    cards = "".join(_file_card(r) for r in results) or '<p class="empty">No JS files with findings.</p>'

    sev_cards = "".join(
        f'<div class="stat" style="border-color:{SEV_COLORS[s]}55">'
        f'<div class="num" style="color:{SEV_COLORS[s]}">{by_sev.get(s,0)}</div>'
        f'<div class="lbl">{s.upper()}</div></div>'
        for s in SEV_ORDER
    )

    collection_rows = "".join(
        f"<tr><td>{html.escape(c.get('domain',''))}</td>"
        f"<td>{c.get('total_urls',0)}</td><td>{c.get('js_urls',0)}</td>"
        f"<td>{html.escape(', '.join(c.get('backends',[])))}</td>"
        f"<td>{html.escape(c.get('error') or '')}</td></tr>"
        for c in payload.get("collection", [])
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>LeakHunter Report</title>
<style>
  :root{{--bg:#090b10;--panel:#141925;--panel2:#1a2130;--line:#222a39;--txt:#e8edf5;--muted:#838ea4;--accent:#19d3a2;--accent2:#f5b13d}}
  *{{box-sizing:border-box}}
  body{{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}}
  header{{padding:24px 28px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#0c0f16,#090b10);border-top:3px solid;border-image:linear-gradient(90deg,var(--accent),var(--accent2)) 1}}
  h1{{margin:0;font-size:20px}} .sub{{color:var(--muted);margin-top:4px;font-size:12px}}
  .wrap{{max-width:1100px;margin:0 auto;padding:20px 28px 60px}}
  .stats{{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}}
  .stat{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:96px;text-align:center}}
  .stat .num{{font-size:26px;font-weight:700}} .stat .lbl{{font-size:11px;color:var(--muted);letter-spacing:.06em}}
  .meta{{display:flex;gap:22px;flex-wrap:wrap;color:var(--muted);font-size:12px;margin-bottom:10px}}
  .meta b{{color:var(--txt)}}
  .filters{{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}}
  .filters button{{background:var(--panel);color:var(--txt);border:1px solid var(--line);border-radius:20px;padding:6px 14px;cursor:pointer;font-size:12px}}
  .filters button.active{{border-color:var(--accent);color:var(--accent)}}
  .card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:10px 0;overflow:hidden}}
  .card-head{{display:flex;align-items:center;gap:10px;padding:12px 14px;cursor:pointer}}
  .card-head .url{{color:var(--accent);text-decoration:none;word-break:break-all;flex:1;font-size:13px}}
  .toggle{{color:var(--muted)}}
  .chips{{padding:0 14px 10px;display:flex;gap:6px;flex-wrap:wrap}}
  .chip{{background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:2px 8px;font-size:11px;color:var(--muted)}}
  .card-body{{display:none;padding:0 14px 14px;border-top:1px solid var(--line)}}
  .card.open .card-body{{display:block}}
  .cat{{margin:12px 0}} .cat h4{{margin:8px 0;font-size:13px;color:#c9d1d9}}
  .cat .cnt{{color:var(--muted);font-weight:400}}
  .cat.err{{color:#ff7a45}}
  .finding{{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin:6px 0}}
  .finding-head{{display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
  .ftype{{font-weight:600}} .fval{{color:#7ee787;word-break:break-all}} .fline{{color:var(--muted);font-size:11px;margin-left:auto}}
  .sev{{font-size:10px;font-weight:700;border-radius:5px;padding:2px 7px;letter-spacing:.05em}}
  details.fcode{{margin-top:6px}} summary{{cursor:pointer;color:var(--accent);font-size:12px}}
  pre{{background:#0d1117;border:1px solid var(--line);border-radius:6px;padding:8px;overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:12px;margin:6px 0 0}}
  .code-ctx{{color:var(--muted)}}
  table{{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px}}
  th,td{{border:1px solid var(--line);padding:6px 8px;text-align:left}} th{{background:var(--panel2)}}
  .empty{{color:var(--muted)}}
  details.coll{{margin:14px 0}} h2{{font-size:15px;border-bottom:1px solid var(--line);padding-bottom:6px}}
</style></head>
<body>
<header>
  <h1>🔒 LeakHunter — Report</h1>
  <div class="sub">Generated {html.escape(str(generated))} · mode: {html.escape(str(payload.get('mode','')))}</div>
</header>
<div class="wrap">
  <div class="meta">
    <span><b>{stats.get('domains',0)}</b> domains</span>
    <span><b>{stats.get('js_urls',0)}</b> JS URLs</span>
    <span><b>{stats.get('analyzed',0)}</b> analyzed</span>
    <span><b>{stats.get('errors',0)}</b> fetch errors</span>
    <span><b>{stats.get('total_findings',0)}</b> findings</span>
  </div>
  <div class="stats">{sev_cards}</div>

  <details class="coll"><summary>Collection details</summary>
    <table><tr><th>Domain</th><th>Total URLs</th><th>JS URLs</th><th>Backends</th><th>Error</th></tr>
    {collection_rows}</table>
  </details>

  <div class="filters">
    <button class="active" data-f="all" onclick="flt(this,'all')">All</button>
    <button data-f="critical" onclick="flt(this,'critical')">Critical</button>
    <button data-f="high" onclick="flt(this,'high')">High</button>
    <button data-f="medium" onclick="flt(this,'medium')">Medium</button>
    <button data-f="low" onclick="flt(this,'low')">Low</button>
    <button onclick="toggleAll(true)">Expand all</button>
    <button onclick="toggleAll(false)">Collapse all</button>
  </div>

  <h2>Files ({len(results)})</h2>
  {cards}
</div>
<script>
  function flt(btn, sev){{
    document.querySelectorAll('.filters button[data-f]').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.card').forEach(c=>{{
      c.style.display = (sev==='all' || c.dataset.sev===sev) ? '' : 'none';
    }});
  }}
  function toggleAll(open){{
    document.querySelectorAll('.card').forEach(c=>c.classList.toggle('open', open));
  }}
</script>
</body></html>"""


def build_payload(collection: List[Dict[str, Any]], results: List[Dict[str, Any]],
                  mode: str) -> Dict[str, Any]:
    by_sev: Dict[str, int] = {s: 0 for s in SEV_ORDER}
    by_cat: Dict[str, int] = {}
    total_findings = 0
    analyzed = 0
    errors = 0
    finding_cats = ("api_keys", "secrets_misc", "credentials", "info_disclosure",
                    "xss_vulnerabilities", "xss_functions", "interesting_comments",
                    "api_endpoints")
    for r in results:
        analyzed += 1
        if r.get("errors"):
            errors += 1
        for cat in finding_cats:
            for f in r.get(cat, []):
                total_findings += 1
                by_sev[f.get("severity", "info")] = by_sev.get(f.get("severity", "info"), 0) + 1
                by_cat[cat] = by_cat.get(cat, 0) + 1
    js_urls = sum(c.get("js_urls", 0) for c in collection)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "stats": {
            "domains": len(collection),
            "js_urls": js_urls,
            "analyzed": analyzed,
            "errors": errors,
            "total_findings": total_findings,
            "findings_by_severity": by_sev,
            "findings_by_category": by_cat,
        },
        "collection": collection,
        "results": results,
    }
