"""reconkit.http - part of the reconkit package."""
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "reconkit/1.4 (+authorised security testing)"

def fetch_json(url, timeout, retries=2):
    """GET a JSON document, returning None on any failure."""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=_headers())
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    return None

def _dir_request(url, timeout):
    """One GET, returning status, size and redirect target without keeping the body."""
    if RATE_DELAY:
        time.sleep(RATE_DELAY)
    req = urllib.request.Request(url, headers=_headers())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(65536)
            length = resp.headers.get("Content-Length")
            return {"status": resp.status, "size": int(length) if length and length.isdigit() else len(body),
                    "redirect": "", "error": ""}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(65536)
        except Exception:
            body = b""
        headers = exc.headers
        length = headers.get("Content-Length") if headers else None
        return {"status": exc.code,
                "size": int(length) if length and length.isdigit() else len(body),
                "redirect": (headers.get("Location", "") if headers else ""), "error": ""}
    except Exception as exc:
        return {"status": 0, "size": 0, "redirect": "", "error": type(exc).__name__}

def _snapshot(url, timeout):
    """Status, byte count and a hash of the first 8 kB of one response."""
    if RATE_DELAY:
        time.sleep(RATE_DELAY)
    req = urllib.request.Request(url, headers=_headers())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(8192)
            return {"status": resp.status, "size": len(body),
                    "fingerprint": hashlib.sha1(body).hexdigest(), "error": ""}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(8192)
        except Exception:
            body = b""
        return {"status": exc.code, "size": len(body),
                "fingerprint": hashlib.sha1(body).hexdigest(), "error": ""}
    except Exception as exc:
        return {"status": 0, "size": 0, "fingerprint": "", "error": type(exc).__name__}

RATE_DELAY = 0.0    # seconds to wait before each request (--delay)

REQUEST_HEADERS = {}    # --header / --cookie, sent with every request

def _headers():
    """Headers for every request: the tool's user agent plus whatever the user passed."""
    merged = {"User-Agent": USER_AGENT}
    merged.update(REQUEST_HEADERS)
    return merged

def mask(value):
    """Show that a secret is there without printing it."""
    text = str(value)
    if len(text) <= 8:
        return text[:2] + "*" * max(1, len(text) - 2)
    return text[:4] + "*" * 8 + text[-2:]

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

_OPENER = urllib.request.build_opener(_NoRedirect)

def _get(url, timeout):
    """GET without following redirects: status, location header and body text."""
    if RATE_DELAY:
        time.sleep(RATE_DELAY)
    req = urllib.request.Request(url, headers=_headers())
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return {"status": resp.status, "location": resp.headers.get("Location", ""),
                    "body": resp.read(16384).decode("utf-8", "replace"), "error": ""}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(16384).decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"status": exc.code, "location": (exc.headers.get("Location", "") if exc.headers else ""),
                "body": body, "error": ""}
    except Exception as exc:
        return {"status": 0, "location": "", "body": "", "error": type(exc).__name__}

def _with_param(url, param, value):
    """Set param=value on the URL, replacing the value if the URL already has it."""
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    encoded = urllib.parse.quote(value, safe="")
    rebuilt = []
    replaced = False
    for name, old_value in query:
        if name == param:
            rebuilt.append((name, encoded))
            replaced = True
        else:
            rebuilt.append((name, old_value))
    if not replaced:
        rebuilt.append((param, encoded))
    query_string = "&".join(f"{n}={v}" for n, v in rebuilt)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query_string, ""))

def _snippet(text, needle, span=60):
    index = text.lower().find(needle.lower())
    if index < 0:
        return ""
    return " ".join(text[max(0, index - span): index + span].split())[:180]
