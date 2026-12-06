"""reconkit.js - part of the reconkit package."""
import re
import time
import urllib.parse
import urllib.request

from . import http
from .http import _get, _headers, mask

JS_MAX_FILES = 12

ENDPOINT_PATTERNS = [
    re.compile(r"""["'`](/(?:api|v1|v2|v3|graphql|rest|admin|internal|auth|user|users|account|"
                 r"upload|download|search|login|logout)[A-Za-z0-9_\-./?=&%]*)["'`]"""),
    re.compile(r"""["'`](https?://[A-Za-z0-9_.\-]+/[A-Za-z0-9_\-./]*)["'`]"""),
]

SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("stripe-live-key", re.compile(r"sk_live_[0-9A-Za-z]{20,}")),
    ("stripe-test-key", re.compile(r"sk_test_[0-9A-Za-z]{20,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("generic-secret", re.compile(
        r"""(?i)(?:api[_-]?key|apikey|secret|token|password|passwd|access[_-]?key)\s*[:=]\s*"""
        r"""["']([A-Za-z0-9_\-]{16,})["']""")),
]

def js_files(urls, timeout, max_files=JS_MAX_FILES):
    """Same-host .js files referenced by these pages."""
    found = []
    hosts = {urllib.parse.urlsplit(u).netloc for u in urls}
    for url in urls:
        row = _get(url, timeout)
        if row["error"] or not row["body"]:
            continue
        for src in re.findall(r"""<script[^>]+src=["']([^"']+)["']""", row["body"], re.I):
            full = urllib.parse.urljoin(url, src.strip())
            parts = urllib.parse.urlsplit(full)
            if parts.scheme not in ("http", "https") or parts.netloc not in hosts:
                continue
            if not parts.path.lower().endswith(".js"):
                continue
            clean = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
            if clean not in found:
                found.append(clean)
            if len(found) >= max_files:
                return found
    return found

def js_scan(urls, timeout, max_files=JS_MAX_FILES):
    """Read the page's own scripts: endpoint-looking strings and likely secrets."""
    files = js_files(urls, timeout, max_files)
    endpoints, secrets, notes = [], [], []
    for file_url in files:
        if http.RATE_DELAY:
            time.sleep(http.RATE_DELAY)
        try:
            with urllib.request.urlopen(urllib.request.Request(file_url, headers=_headers()),
                                        timeout=timeout) as resp:
                body = resp.read(400000).decode("utf-8", "replace")
        except Exception as exc:
            notes.append(f"{file_url}: {type(exc).__name__}")
            continue
        for pattern in ENDPOINT_PATTERNS:
            for hit in pattern.findall(body):
                if hit not in endpoints:
                    endpoints.append(hit)
        for label, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(body):
                token = match.group(1) if match.groups() else match.group(0)
                line = body[max(0, match.start() - 40): match.end() + 40]
                secrets.append({"file": file_url, "kind": label, "masked": mask(token),
                                "context": " ".join(line.split())[:160].replace(token, mask(token))})
                break
    return {"files": files, "endpoints": endpoints[:40], "secrets": secrets, "notes": notes}
