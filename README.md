# LeakHunter
<<<<<<< HEAD

Find secrets, API endpoints, and XSS sinks in JavaScript — for a single file, a list
of URLs, or **entire target domains**. For domain mode it collects URLs from passive
sources — `waybackurls` + `gau` (or a built-in native fallback: Wayback CDX, Common
Crawl, OTX) — and can optionally **live-crawl** the target's pages, then filters
everything down to `.js` files, fetches each one, and runs the analysis engine.


> For **authorized** security testing and education only. Only scan assets you own or
> have explicit permission to test.

## What it detects

- **API keys & tokens** — AWS, Google, GitHub/GitLab, Stripe, Slack, Twilio, SendGrid,
  Mailgun, Mailchimp, Square, PayPal/Braintree, Firebase, npm, Heroku, OpenAI, Anthropic,
  Facebook, JWTs, and generic `apiKey=/secret=/token=` assignments.
- **Other secrets** — private key blocks, DB connection strings, credentials embedded in URLs, basic-auth headers.
- **Credentials** — hardcoded passwords / usernames.
- **XSS sinks & functions** — `innerHTML`/`outerHTML`, `document.write`, `eval()` with
  dynamic input, `new Function`, `dangerouslySetInnerHTML`, jQuery DOM injection, etc.
- **API endpoints** — `fetch`, `axios`, `XMLHttpRequest`, jQuery AJAX, `/api/...` paths, WebSocket URLs.
- **Information disclosure** — verbose errors & stack traces (PHP/Java/.NET/Python/Rails),
  SQL errors, debug pages (Werkzeug/Django/Whoops/phpinfo/Spring Actuator), directory
  listings, internal IPs and absolute filesystem paths. Found both in fetched content and,
  with `--infoscan`, by actively probing each host (see below).
- **Parameters, paths/files, emails, interesting comments** (TODO/FIXME/SECURITY…).

Findings carry a severity (`critical` → `info`), line number, code snippet, and context.
Secret values are masked by default (`--no-mask` to disable).

### Information-disclosure scan (`--infoscan`, active)

For domain recon, LeakHunter also runs an active info-disclosure scan of each host that
generalizes the PortSwigger "Information Disclosure" lab classes to any target (it is not
tied to those labs):

- **Source/backup exposure** — `*.bak`, `*~`, `backup.zip`, `*.sql` dumps, `wp-config.php.bak`, source maps.
- **Version-control exposure** — `/.git/HEAD`, `/.git/config`, `/.git/logs/HEAD`, `/.svn`, `/.hg`.
- **Debug / info pages** — `phpinfo.php`, Spring Boot `actuator/env` & `heapdump`, Symfony/Yii/Laravel profilers, `server-status`.
- **Config/secret files** — `/.env`, `web.config`, `docker-compose.yml`, etc. (exposed `.env`/backups are then re-analyzed so any secrets inside are surfaced).
- **Verbose errors** — error-triggering probes plus content scanning for stack traces / SQL errors / debug output.
- **Tech & version disclosure** — `Server`, `X-Powered-By`, `X-AspNet(-Mvc)-Version`, `X-Debug-Token`, etc.
- **HTTP TRACE / cross-site tracing** — and reflected auth headers.

Path probing uses a soft-404 baseline + content signatures to keep false positives low.
This sends requests directly to the target — it's on by default for domain mode; disable
with `--no-infoscan`.

## Install

```bash
pip install -r requirements.txt
```

Optional but recommended for domain recon (faster, broader than the native fallback):

```bash
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
# ensure $(go env GOPATH)/bin is on your PATH
```

If those binaries aren't found, the tool automatically falls back to native Python
collection (Wayback Machine CDX API, Common Crawl, AlienVault OTX).

## CLI

```bash
# One domain (auto backend)
python cli.py -d example.com

# A file of domains, native collection only, custom output dir
python cli.py -l targets.txt -m native -o ./out

# Analyze JS URLs directly (skip collection)
python cli.py -uf js_urls.txt
python cli.py -u https://example.com/app.js

# A page URL is auto-expanded: the page AND every JS file it references are
# analyzed. Disable with --no-expand. (Direct .js URLs are analyzed as-is.)
python cli.py -u https://example.com/

# Crawl the whole site (in-scope pages) for JS, then analyze everything found
python cli.py -u https://example.com/ --crawl --crawl-pages 30 --crawl-depth 2

# Passive sources + ACTIVE live crawl of the target's pages
python cli.py -d example.com --crawl --crawl-pages 60 --crawl-depth 2

# Info-disclosure scan is ON by default for domains; disable it with:
python cli.py -d example.com --no-infoscan

# Reveal full secret values, include zero-finding files, cap workload
python cli.py -d example.com --no-mask --all-files --max-urls 500 -t 20
```

Key flags: `-d/--domain`, `-l/--list`, `-u/--url`, `-uf/--url-list`,
`-m/--mode {auto,binaries,native}`, `--providers wayback,commoncrawl,otx`,
`--no-subs`, `--crawl`, `--crawl-pages`, `--crawl-depth`,
`--infoscan/--no-infoscan`, `--infoscan-timeout`,
`-t/--threads`, `--timeout`, `--no-mask`, `--all-files`,
`--max-urls`, `-o/--output`, `--formats json,html`, `--save-urls`, `-q`.

`--crawl` is **active reconnaissance**: it fetches the target's own pages (root +
in-scope links, capped by `--crawl-pages`/`--crawl-depth`) and extracts JS from
`<script src>` tags and `.js` references. Use it only against assets you're authorized
to test. Without `--crawl`, collection is purely passive (archives/indexes).

Each run writes `report-<timestamp>.json` and `report-<timestamp>.html` to the output
dir (default `./leakhunter-output`) and prints a colorized terminal summary.

## Web UI

```bash
python app.py     # http://127.0.0.1:5000
```

Tabs: **Single URL**, **Multiple URLs**, **Upload File** (URL list or a `.js` file),
**Paste Code**, and **Domain Recon** (the wayback/gau pipeline, with an optional
**live crawl** checkbox for active collection). The UI caps a recon run to a handful of
domains / a few hundred JS files / a small crawl budget for responsiveness — use the CLI
for large scans. Caps are configurable via env: `LEAKHUNTER_WEB_MAX_DOMAINS`,
`LEAKHUNTER_WEB_MAX_JS`, `LEAKHUNTER_WEB_THREADS`, `LEAKHUNTER_WEB_MAX_CRAWL_PAGES`.

Completed scans are saved to a **Scan history** (in your browser's `localStorage`, so it
survives reloads). Each entry can be re-opened, downloaded as JSON or as a self-contained
HTML report, or deleted, and there's a Clear-all. Running a new scan no longer discards the
previous one.

## Files

| File | Purpose |
|------|---------|
| `analyzer.py` | Core regex engine (`JavaScriptAnalyzer`, `AnalysisResult`). |
| `collector.py` | URL collection: waybackurls/gau + native providers, live crawler, JS filtering. |
| `infoscan.py` | Active per-host information-disclosure scanner (paths/headers/TRACE/errors). |
| `cli.py` | Command-line recon pipeline. |
| `report.py` | JSON / HTML report + terminal summary. |
| `app.py` + `templates/` + `static/` | Flask web UI. |
| `test.js` | Synthetic fixture with planted (fake) findings for testing. |

## Quick test

```bash
python analyzer.py test.js        # should report planted AWS/Google/GitHub keys, XSS sinks, etc.
python cli.py -uf <(echo)         # see --help for all options
```
=======
js leaks finder
>>>>>>> f33f5164d044d0b98bf39b71cc105fcc0e76f6dd
