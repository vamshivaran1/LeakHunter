#!/usr/bin/env python3
"""
LeakHunter - core engine.

Regex-based detection of sensitive data and potential vulnerabilities in
JavaScript source: API keys/secrets, credentials, emails, XSS sinks,
API endpoints, parameters, paths, and interesting comments.

Built from scratch (inspired by zack0x01/JS-Analyser) with an expanded
secret ruleset, severity scoring, secret masking, and de-duplication.
"""

from __future__ import annotations

import re
import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --------------------------------------------------------------------------- #
# Severity ordering helper
# --------------------------------------------------------------------------- #
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def severity_rank(sev: str) -> int:
    return SEVERITY_ORDER.get((sev or "info").lower(), 0)


@dataclass
class AnalysisResult:
    """Structured result for a single analyzed JavaScript source."""

    url: str
    source: str = "url"  # "url" | "file" | "inline"
    api_keys: List[Dict[str, Any]] = field(default_factory=list)
    credentials: List[Dict[str, Any]] = field(default_factory=list)
    emails: List[Dict[str, Any]] = field(default_factory=list)
    interesting_comments: List[Dict[str, Any]] = field(default_factory=list)
    xss_vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    xss_functions: List[Dict[str, Any]] = field(default_factory=list)
    api_endpoints: List[Dict[str, Any]] = field(default_factory=list)
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    paths_directories: List[Dict[str, Any]] = field(default_factory=list)
    secrets_misc: List[Dict[str, Any]] = field(default_factory=list)
    info_disclosure: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    file_size: int = 0
    analysis_timestamp: str = ""

    # Categories that count toward the "findings" total (paths/params/emails
    # are high-volume/low-signal, surfaced but not counted as findings).
    FINDING_FIELDS = (
        "api_keys",
        "credentials",
        "xss_vulnerabilities",
        "xss_functions",
        "secrets_misc",
        "info_disclosure",
        "interesting_comments",
        "api_endpoints",
    )

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("FINDING_FIELDS", None)
        d["counts"] = self.counts()
        d["highest_severity"] = self.highest_severity()
        return d

    def counts(self) -> Dict[str, int]:
        return {
            "api_keys": len(self.api_keys),
            "credentials": len(self.credentials),
            "emails": len(self.emails),
            "interesting_comments": len(self.interesting_comments),
            "xss_vulnerabilities": len(self.xss_vulnerabilities),
            "xss_functions": len(self.xss_functions),
            "api_endpoints": len(self.api_endpoints),
            "parameters": len(self.parameters),
            "paths_directories": len(self.paths_directories),
            "secrets_misc": len(self.secrets_misc),
            "info_disclosure": len(self.info_disclosure),
        }

    def total_findings(self) -> int:
        return sum(len(getattr(self, f)) for f in self.FINDING_FIELDS)

    def highest_severity(self) -> str:
        best = "info"
        for fld in self.FINDING_FIELDS:
            for item in getattr(self, fld):
                if severity_rank(item.get("severity", "info")) > severity_rank(best):
                    best = item.get("severity", "info")
        return best


def mask_secret(value: str, keep: int = 4) -> str:
    """Mask the middle of a secret so reports don't leak full credentials."""
    if not value:
        return value
    v = value.strip()
    if len(v) <= keep * 2:
        return v[0] + "*" * (len(v) - 1) if len(v) > 1 else "*"
    return f"{v[:keep]}{'*' * min(len(v) - keep * 2, 24)}{v[-keep:]}"


class JavaScriptAnalyzer:
    """Regex-based JS secret/leak and vulnerability scanner (LeakHunter engine)."""

    MAX_FILE_BYTES = 12 * 1024 * 1024  # 12 MB cap

    def __init__(self, context_lines: int = 3, mask: bool = True):
        self.context_lines = context_lines
        self.mask = mask

        # (pattern, label, severity, strict)
        # strict=True  -> high-confidence, never filtered as a false positive
        # strict=False -> generic, runs through the false-positive filter
        self.api_key_patterns: List[Tuple[str, str, str, bool]] = [
            # ---- AWS ----
            (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "critical", True),
            (r"A3T[A-Z0-9][0-9A-Z]{13}", "AWS Access Key ID", "critical", True),
            (r"(?i)aws(.{0,20})?(secret|private)[^a-z0-9]{0,4}[:=]\s*['\"]([a-z0-9/+=]{40})['\"]",
             "AWS Secret Access Key", "critical", True),
            # ---- Google ----
            (r"AIza[0-9A-Za-z\-_]{35}", "Google API Key", "high", True),
            (r"ya29\.[0-9A-Za-z\-_]+", "Google OAuth Access Token", "high", True),
            (r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
             "Google OAuth Client ID", "medium", True),
            # ---- GitHub / GitLab ----
            (r"ghp_[A-Za-z0-9]{36}", "GitHub Personal Access Token", "critical", True),
            (r"gho_[A-Za-z0-9]{36}", "GitHub OAuth Token", "critical", True),
            (r"ghu_[A-Za-z0-9]{36}", "GitHub User-to-Server Token", "critical", True),
            (r"ghs_[A-Za-z0-9]{36}", "GitHub Server-to-Server Token", "critical", True),
            (r"ghr_[A-Za-z0-9]{36}", "GitHub Refresh Token", "critical", True),
            (r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}",
             "GitHub Fine-grained PAT", "critical", True),
            (r"glpat-[A-Za-z0-9\-_]{20}", "GitLab Personal Access Token", "critical", True),
            # ---- Payment providers ----
            (r"sk_live_[0-9a-zA-Z]{24,}", "Stripe Live Secret Key", "critical", True),
            (r"rk_live_[0-9a-zA-Z]{24,}", "Stripe Live Restricted Key", "critical", True),
            (r"sk_test_[0-9a-zA-Z]{24,}", "Stripe Test Secret Key", "medium", True),
            (r"pk_live_[0-9a-zA-Z]{24,}", "Stripe Live Publishable Key", "low", True),
            (r"sq0atp-[0-9A-Za-z\-_]{22}", "Square Access Token", "critical", True),
            (r"sq0csp-[0-9A-Za-z\-_]{43}", "Square OAuth Secret", "critical", True),
            (r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}",
             "PayPal/Braintree Access Token", "critical", True),
            # ---- Comms / messaging ----
            (r"xox[baprs]-[0-9A-Za-z\-]{10,48}", "Slack Token", "critical", True),
            (r"https://hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z]+",
             "Slack Webhook URL", "high", True),
            (r"SK[0-9a-fA-F]{32}", "Twilio API Key SID", "high", True),
            (r"AC[0-9a-fA-F]{32}", "Twilio Account SID", "medium", True),
            (r"SG\.[\w\-]{22}\.[\w\-]{43}", "SendGrid API Key", "critical", True),
            (r"key-[0-9a-zA-Z]{32}", "Mailgun API Key", "high", True),
            (r"[0-9a-f]{32}-us[0-9]{1,2}", "Mailchimp API Key", "high", True),
            # ---- Cloud / infra / misc providers ----
            (r"AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}",
             "Firebase Cloud Messaging Key", "high", True),
            (r"npm_[A-Za-z0-9]{36}", "npm Access Token", "high", True),
            (r"(?i)heroku[a-z0-9_ .\-,]*[:=]\s*['\"]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['\"]",
             "Heroku API Key", "high", True),
            (r"sk-ant-[A-Za-z0-9\-_]{20,}", "Anthropic API Key", "critical", True),
            (r"sk-(proj-)?[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}", "OpenAI API Key", "critical", True),
            (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "critical", True),
            (r"EAACEdEose0cBA[0-9A-Za-z]+", "Facebook Access Token", "high", True),
            (r"(?i)facebook[a-z0-9_ .\-,]*[:=]\s*['\"]([0-9a-f]{32})['\"]",
             "Facebook Secret", "high", True),
            (r"AKfycb[0-9A-Za-z\-_]{100,}", "Google Apps Script Token", "medium", True),
            (r"(?i)cloudinary://[0-9]+:[A-Za-z0-9\-_]+@[a-z0-9]+", "Cloudinary URL", "high", True),
            # ---- Generic (filtered) ----
            (r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{20,})['\"]",
             "Generic API Key", "medium", False),
            (r"(?i)(secret[_-]?key|client[_-]?secret|secret)\s*[:=]\s*['\"]([A-Za-z0-9_\-/+=]{16,})['\"]",
             "Generic Secret", "medium", False),
            (r"(?i)(auth[_-]?token|access[_-]?token|bearer)\s*[:=]\s*['\"]([A-Za-z0-9_\-\.=]{20,})['\"]",
             "Generic Auth Token", "medium", False),
            (r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
             "JWT Token", "medium", False),
        ]

        # High-confidence "misc secrets" (private keys, basic-auth URLs, etc.)
        self.secret_misc_patterns: List[Tuple[str, str, str, bool]] = [
            (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
             "Private Key Block", "critical", True),
            (r"(?i)\b(?:ftp|https?)://[A-Za-z0-9._%+\-]+:[^@\s/'\"]{3,}@[A-Za-z0-9.\-]+",
             "Credentials in URL", "high", True),
            (r"(?i)basic\s+[A-Za-z0-9+/=]{16,}", "Basic Auth Header", "medium", False),
            (r"(?i)(mongodb(?:\+srv)?|postgres|postgresql|mysql|redis)://[^\s'\"]+",
             "Database Connection String", "high", True),
            (r"(?i)jdbc:[a-z0-9]+://[^\s'\"]+", "JDBC Connection String", "high", True),
        ]

        self.credential_patterns: List[Tuple[str, str, str, bool]] = [
            (r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{4,})['\"]", "Password", "high", False),
            (r"(?i)(db[_-]?pass(word)?|database[_-]?password)\s*[:=]\s*['\"]([^'\"]{4,})['\"]",
             "Database Password", "high", False),
            # password passed as a method argument, e.g. .withPassword("..."), setPassword('...')
            (r"(?i)\b(?:set|with)?password\s*\(\s*['\"]([^'\"]{3,})['\"]", "Password (in code)", "high", False),
            # password inside a connection/URL string, e.g. ?user=x&password=secret
            (r"(?i)[?&;]\s*(?:password|passwd|pwd)\s*=\s*([^\s&;'\"<>]{3,})", "Password in connection string", "high", True),
            (r"(?i)(username|user[_-]?name|userid|login)\s*[:=]\s*['\"]([^'\"]{3,})['\"]",
             "Username", "low", False),
        ]

        self.email_patterns: List[Tuple[str, str, str, bool]] = [
            (r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b", "Email Address", "info", True),
        ]

        self.comment_patterns: List[Tuple[str, str, str, bool]] = [
            (r"//[^\n]*\b(TODO|FIXME|XXX|HACK|BUG|NOTE|SECURITY|DEPRECATED|WARNING|TEMP)\b[^\n]*",
             "Interesting Comment", "info", True),
            (r"/\*[\s\S]{0,400}?\b(TODO|FIXME|XXX|HACK|BUG|SECURITY|DEPRECATED|WARNING)\b[\s\S]{0,200}?\*/",
             "Interesting Comment (block)", "info", True),
            (r"//[^\n]*\b(password|secret|api[_-]?key|token|admin|backdoor|debug|hardcoded|private[_-]?key)\b[^\n]*",
             "Suspicious Comment", "low", False),
        ]

        # (pattern, label, severity)
        self.xss_patterns: List[Tuple[str, str, str]] = [
            (r"\.innerHTML\s*=\s*([^;\n]+)", "innerHTML assignment", "high"),
            (r"\.outerHTML\s*=\s*([^;\n]+)", "outerHTML assignment", "high"),
            (r"\.innerHTML\s*\+=\s*([^;\n]+)", "innerHTML concatenation", "high"),
            (r"document\.write(?:ln)?\s*\(([^)]+)\)", "document.write()", "high"),
            (r"\beval\s*\([^)]*(\$|location|window\.|document\.|user|input|param|query|search|hash)",
             "eval() with dynamic input", "critical"),
            (r"\bnew\s+Function\s*\(", "new Function()", "high"),
            (r"\bsetTimeout\s*\(\s*['\"]", "setTimeout() with string", "medium"),
            (r"\bsetInterval\s*\(\s*['\"]", "setInterval() with string", "medium"),
            (r"dangerouslySetInnerHTML\s*=\s*\{", "React dangerouslySetInnerHTML", "high"),
            (r"\.insertAdjacentHTML\s*\(", "insertAdjacentHTML()", "high"),
            (r"\$\([^)]+\)\.(?:html|append|prepend|after|before)\s*\(([^)]+)\)",
             "jQuery DOM injection", "medium"),
            (r"(?:window\.)?location\s*=\s*([^;\n]+)", "location assignment", "medium"),
            (r"location\.(?:href|hash|search)\s*=\s*([^;\n]+)", "location.href/hash sink", "medium"),
            (r"\.setAttribute\s*\(\s*['\"](?:src|href|on\w+)['\"]", "setAttribute on sink attr", "low"),
        ]

        self.xss_function_patterns: List[Tuple[str, str, str]] = [
            (r"function\s+(\w+)\s*\([^)]*\)\s*\{[\s\S]{0,200}?\.(innerHTML|outerHTML)",
             "Function writing to innerHTML", "high"),
            (r"function\s+(\w+)\s*\([^)]*\)\s*\{[\s\S]{0,200}?\beval\s*\(",
             "Function calling eval()", "critical"),
            (r"function\s+(\w+)\s*\([^)]*\)\s*\{[\s\S]{0,200}?document\.write",
             "Function calling document.write", "high"),
            (r"\.(onclick|onerror|onload|onmouseover|onfocus)\s*=\s*function",
             "Inline event handler assignment", "low"),
        ]

        # (pattern, label) - group with the URL/endpoint is auto-detected
        self.api_patterns: List[Tuple[str, str]] = [
            (r"fetch\s*\(\s*['\"]([^'\"]+)['\"]", "fetch()"),
            (r"fetch\s*\(\s*`([^`]+)`", "fetch() template"),
            (r"\.open\s*\(\s*['\"](?:GET|POST|PUT|DELETE|PATCH|HEAD)['\"]\s*,\s*['\"]([^'\"]+)['\"]",
             "XMLHttpRequest.open()"),
            (r"axios\.(?:get|post|put|delete|patch|head)\s*\(\s*['\"]([^'\"]+)['\"]", "axios"),
            (r"axios\s*\(\s*\{[^}]*url\s*:\s*['\"]([^'\"]+)['\"]", "axios config"),
            (r"\$\.(?:ajax|get|post|getJSON)\s*\(\s*\{[^}]*url\s*:\s*['\"]([^'\"]+)['\"]", "jQuery AJAX"),
            (r"\$\.(?:ajax|get|post|getJSON)\s*\(\s*['\"]([^'\"]+)['\"]", "jQuery AJAX (short)"),
            (r"['\"]((?:https?:)?//[^'\"]+/api/[^'\"]*)['\"]", "Absolute API URL"),
            (r"['\"](/(?:api|rest|graphql|v\d+)/[^'\"\s]+)['\"]", "API path"),
            (r"(?i)(?:base[_-]?url|api[_-]?url|endpoint|host)\s*[:=]\s*['\"]([^'\"]+)['\"]",
             "Base/API URL variable"),
            (r"['\"]((?:wss?|ws)://[^'\"]+)['\"]", "WebSocket URL"),
        ]

        self.parameter_patterns: List[Tuple] = [
            # --- URL / request parameters ---
            (r"['\"]([^'\"]*[?&][\w\-\[\]]+=[^'\"&\s]*(?:&[\w\-\[\]]+=[^'\"&\s]*)*)['\"]",
             "URL with query parameters"),
            (r"[?&]([\w\-\[\]]{1,40})=", "Query parameter name"),
            (r"\.(?:get|getAll|has|set|append)\s*\(\s*['\"]([\w\-\[\]]+)['\"]", "URLSearchParams param"),
            (r"params\s*[:=]\s*\{([^}]{1,200})\}", "Request params object"),
            (r"\bdata\s*[:=]\s*\{([^}]{1,200})\}", "Request data object"),
            # --- function parameters ---
            (r"function\s+(\w+)\s*\(([^)]*)\)", "Function parameters"),
            (r"function\s*\(([^)]*)\)", "Anonymous function parameters"),
            (r"(\w+)\s*[:=]\s*function\s*\(([^)]*)\)", "Function expression parameters"),
            (r"\(([^)]*)\)\s*=>", "Arrow function parameters"),
            (r"(?:const|let|var)\s+\{([^}]+)\}\s*=", "Destructuring parameters"),
            (r"(?:const|let|var)\s+\[([^\]]+)\]\s*=", "Array destructuring"),
            # --- sensitive parameters (higher signal) ---
            (r"(?i)[?&\"']((?:[\w\-]*?)(?:apikey|api[_-]?key|access[_-]?token|auth[_-]?token|"
             r"token|secret|password|passwd|pwd|session|sessid|jwt|otp|signature|credential)[\w\-]*)\s*=",
             "Sensitive parameter", "low", True),
            (r"(?i)['\"]?\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
             r"session[_-]?id|password|secret|token)\b['\"]?\s*[:=]",
             "Sensitive parameter name", "low", True),
        ]

        self.path_patterns: List[Tuple[str, str]] = [
            (r"['\"](/[A-Za-z0-9_\-./]{2,})['\"]", "Absolute path"),
            (r"['\"](\.\.?/[A-Za-z0-9_\-./]+)['\"]", "Relative path"),
            (r"['\"]([A-Za-z0-9_\-/]+\.(?:js|json|php|aspx?|jsp|xml|cfg|conf|env|bak|sql|yml|yaml))['\"]",
             "File reference"),
            (r"(?i)(?:path|dir|file|folder)\s*[:=]\s*['\"]([^'\"]{2,})['\"]", "Path variable"),
        ]

        # Information disclosure — signatures of verbose errors, debug pages,
        # stack traces, directory listings, internal infra leaking into a
        # response body (HTML/JS/text). Generalizes the PortSwigger
        # "information disclosure" classes to any target.
        # (pattern, label, severity, strict)
        self.info_disclosure_patterns: List[Tuple[str, str, str, bool]] = [
            # ---- stack traces / framework errors ----
            (r"Traceback \(most recent call last\)", "Python stack trace", "high", True),
            (r"\bat [\w.$]+\([\w$]+\.java:\d+\)", "Java stack trace", "high", True),
            (r"\b[\w.]+(?:Exception|Error):\s.*\n?\s*at\s", "Exception stack trace", "high", True),
            (r"System\.[\w.]+Exception", ".NET exception", "high", True),
            (r"(?i)\bFatal error\b\s*(?:</[a-z]+>)?\s*:.{0,180}?\bon line\s+\d+", "PHP fatal error", "high", True),
            (r"(?i)\bWarning\b\s*(?:</[a-z]+>)?\s*:.{0,160}?\bon line\s+\d+", "PHP warning (verbose error)", "medium", True),
            (r"(?i)\bNotice\b\s*(?:</[a-z]+>)?\s*:.{0,160}?\bon line\s+\d+", "PHP notice (verbose error)", "low", True),
            (r"(?i)\bStack trace\b:\s*#0\s", "Verbose stack trace", "high", True),
            (r"(?i)org\.springframework\.[\w.]+Exception", "Spring exception", "high", True),
            (r"(?i)\bgoroutine \d+ \[", "Go panic/stack trace", "high", True),
            (r"(?i)(?:ActiveRecord|ActionController)::[\w:]+", "Rails error", "high", True),
            # ---- SQL errors ----
            (r"(?i)SQL syntax.{0,60}?MySQL", "MySQL error (verbose)", "high", True),
            (r"(?i)Warning:\s*mysqli?_", "MySQL error (verbose)", "high", True),
            (r"(?i)SQLSTATE\[", "SQL error (SQLSTATE)", "high", True),
            (r"ORA-\d{5}", "Oracle SQL error", "high", True),
            (r"(?i)Microsoft OLE DB Provider for", "MSSQL OLE DB error", "high", True),
            (r"(?i)Unclosed quotation mark after the character string", "MSSQL error", "high", True),
            (r"(?i)PostgreSQL.{0,40}?(?:ERROR|query failed)", "PostgreSQL error", "high", True),
            # ---- debug pages / phpinfo / actuator ----
            (r"(?i)DEBUG\s*=\s*True", "Django DEBUG=True", "high", True),
            (r"(?i)You're seeing this error because you have", "Django debug page", "high", True),
            (r"Werkzeug Debugger", "Werkzeug debugger exposed", "critical", True),
            (r"(?i)<title>\s*Whoops", "Whoops! debug page (Laravel/PHP)", "high", True),
            (r"phpinfo\(\)|<title>phpinfo\(\)</title>", "phpinfo() output", "high", True),
            (r"(?i)PHP Version</td>", "phpinfo() output", "high", True),
            (r"X-Debug-Token", "Symfony profiler token", "medium", True),
            (r'(?i)"propertySources"\s*:|"systemProperties"\s*:', "Spring Actuator /env exposure", "critical", True),
            # ---- directory listing ----
            (r"(?i)<title>\s*Index of /", "Directory listing", "medium", True),
            (r"(?i)<h1>\s*Index of /", "Directory listing", "medium", True),
            (r"(?i)Directory listing for /", "Directory listing", "medium", True),
            # ---- version control config / source ----
            (r"\[core\]\s*\n?\s*repositoryformatversion", "Exposed .git config", "high", True),
            (r"ref:\s*refs/heads/", "Exposed .git HEAD", "high", True),
            # ---- internal infra leakage ----
            (r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
             r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", "Internal IP address", "low", True),
            (r"(?<![\w.])(?:/(?:home|var|usr|opt|etc|srv)/[\w./-]{3,})", "Server filesystem path", "low", True),
            (r"[A-Za-z]:\\(?:inetpub|Windows|Users|xampp|wamp)\\[\w\\.-]+", "Windows filesystem path", "low", True),
        ]

        # Common low-signal false positives for the generic (non-strict) rules.
        self._fp_substrings = [
            "example.com", "example.org", "example.net", "localhost", "127.0.0.1",
            "your_api_key", "your-api-key", "yourapikey", "your_secret", "api_key_here",
            "secret_here", "xxxxxxxx", "placeholder", "<your", "changeme", "dummy",
            "test_key", "sample", "lorem", "foobar", "0000000000",
            ": false", ": true", ": null", ": undefined", "=false", "=true",
            "=null", "=undefined", "process.env", "import.meta.env",
        ]

    # ------------------------------------------------------------------ #
    # Fetching
    # ------------------------------------------------------------------ #
    def fetch_js_file(self, url: str, timeout: int = 30,
                      session: Optional[requests.Session] = None) -> Tuple[Optional[str], Optional[str]]:
        """Download a JS file. Returns (content, error)."""
        if "0.0.0.0" in url:
            url = url.replace("0.0.0.0", "localhost")
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
            "Accept": "application/javascript, text/javascript, */*",
        }
        getter = session.get if session is not None else requests.get
        try:
            resp = getter(url, headers=headers, timeout=timeout, verify=False,
                          stream=True, allow_redirects=True)
            resp.raise_for_status()
            clen = resp.headers.get("Content-Length")
            if clen and clen.isdigit() and int(clen) > self.MAX_FILE_BYTES:
                return None, f"file too large ({int(clen)} bytes)"
            chunks, total = [], 0
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > self.MAX_FILE_BYTES:
                    chunks.append(chunk[: self.MAX_FILE_BYTES - (total - len(chunk))])
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
            return raw.decode("utf-8", errors="ignore"), None
        except requests.exceptions.Timeout:
            return None, "timeout"
        except requests.exceptions.SSLError:
            return None, "ssl error"
        except requests.exceptions.ConnectionError:
            return None, "connection error"
        except requests.exceptions.RequestException as exc:
            return None, str(exc)[:160]
        except Exception as exc:  # noqa: BLE001
            return None, str(exc)[:160]

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def is_false_positive(self, text: str, label: str) -> bool:
        low = text.lower()
        for fp in self._fp_substrings:
            if fp in low:
                return True
        if label == "JWT Token":
            parts = text.split(".")
            if len(parts) < 3 or len(text) < 40:
                return True
        if label in ("Username",) and len(text) > 120:
            return True
        return False

    @staticmethod
    def _looks_minified(content: str) -> bool:
        nl = content.count("\n")
        return nl < 5 and len(content) > 5000

    def _build_finding(self, content: str, lines: List[str], match: re.Match,
                       label: str, severity: str, category: str,
                       minified: bool) -> Dict[str, Any]:
        match_text = match.group(0)
        start = match.start()
        line_num = content.count("\n", 0, start) + 1

        if minified:
            s = max(0, start - 120)
            e = min(len(content), match.end() + 120)
            snippet = content[s:e].strip()
            code = snippet
            context = snippet
        else:
            line_idx = line_num - 1
            code = lines[line_idx].strip() if line_idx < len(lines) else match_text
            if len(code) > 400:
                code = code[:200] + " … " + code[-120:]
            c0 = max(0, line_idx - self.context_lines)
            c1 = min(len(lines), line_idx + self.context_lines + 1)
            context = "\n".join(lines[c0:c1])

        # The "value" is the most specific captured group when present.
        value = match_text
        if match.groups():
            value = match.groups()[-1] or match_text

        display = mask_secret(value) if (self.mask and category in ("api_keys", "credentials", "secrets_misc")) else value
        return {
            "type": label,
            "category": category,
            "severity": severity,
            "match": (match_text[:300] + "…") if len(match_text) > 300 else match_text,
            "value": (display[:200] + "…") if len(str(display)) > 200 else display,
            "line": line_num,
            "code": code,
            "context": context if len(context) <= 1200 else context[:1200] + " …",
        }

    def _find(self, content: str, lines: List[str], patterns, category: str,
              default_sev: str, minified: bool) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        seen = set()
        for pat in patterns:
            if len(pat) == 4:
                rx, label, sev, strict = pat
            elif len(pat) == 3:
                rx, label, sev = pat
                strict = True
            else:
                rx, label = pat
                sev, strict = default_sev, True
            try:
                regex = re.compile(rx, re.MULTILINE)
            except re.error:
                continue
            for m in regex.finditer(content):
                mt = m.group(0)
                if not strict and self.is_false_positive(mt, label):
                    continue
                key = (label, mt.strip()[:200])
                if key in seen:
                    continue
                seen.add(key)
                out.append(self._build_finding(content, lines, m, label, sev, category, minified))
                if len(out) >= 500:  # safety cap per category per file
                    return out
        out.sort(key=lambda f: severity_rank(f["severity"]), reverse=True)
        return out

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def analyze_content(self, content: str, url: str = "inline", source: str = "inline") -> AnalysisResult:
        result = AnalysisResult(url=url, source=source,
                                analysis_timestamp=datetime.now(timezone.utc).isoformat())
        if not content:
            result.errors.append("empty content")
            return result
        result.file_size = len(content.encode("utf-8", errors="ignore"))
        lines = content.split("\n")
        minified = self._looks_minified(content)

        result.api_keys = self._find(content, lines, self.api_key_patterns, "api_keys", "medium", minified)
        result.secrets_misc = self._find(content, lines, self.secret_misc_patterns, "secrets_misc", "high", minified)
        result.credentials = self._find(content, lines, self.credential_patterns, "credentials", "high", minified)
        result.emails = self._find(content, lines, self.email_patterns, "emails", "info", minified)
        result.interesting_comments = self._find(content, lines, self.comment_patterns, "interesting_comments", "info", minified)
        result.xss_vulnerabilities = self._find(content, lines, self.xss_patterns, "xss_vulnerabilities", "high", minified)
        result.xss_functions = self._find(content, lines, self.xss_function_patterns, "xss_functions", "high", minified)
        result.api_endpoints = self._find(content, lines, self.api_patterns, "api_endpoints", "info", minified)
        result.parameters = self._find(content, lines, self.parameter_patterns, "parameters", "info", minified)
        result.paths_directories = self._find(content, lines, self.path_patterns, "paths_directories", "info", minified)
        result.info_disclosure = self._find(content, lines, self.info_disclosure_patterns, "info_disclosure", "medium", minified)
        return result

    def analyze_url(self, url: str, timeout: int = 30,
                    session: Optional[requests.Session] = None) -> AnalysisResult:
        content, err = self.fetch_js_file(url, timeout=timeout, session=session)
        if err:
            res = AnalysisResult(url=url, source="url",
                                 analysis_timestamp=datetime.now(timezone.utc).isoformat())
            res.errors.append(f"fetch failed: {err}")
            return res
        return self.analyze_content(content, url=url, source="url")

    def analyze_file(self, path: str) -> AnalysisResult:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read()
        except OSError as exc:
            res = AnalysisResult(url=path, source="file",
                                 analysis_timestamp=datetime.now(timezone.utc).isoformat())
            res.errors.append(f"read failed: {exc}")
            return res
        return self.analyze_content(content, url=path, source="file")


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("usage: python analyzer.py <url|file.js>")
        raise SystemExit(1)
    target = sys.argv[1]
    az = JavaScriptAnalyzer()
    r = az.analyze_url(target) if target.startswith("http") else az.analyze_file(target)
    print(json.dumps(r.to_dict(), indent=2))
