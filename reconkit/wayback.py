"""reconkit.wayback - part of the reconkit package."""
import json
import urllib.parse
import urllib.request

from .http import _headers

WAYBACK_LIMIT = 300        # how many rows to ask the CDX API for

WAYBACK_PROBE = 25         # how many of those to actually probe

ASSET_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2",
                  ".ttf", ".eot", ".mp4", ".webm", ".pdf", ".zip", ".gz", ".map", ".bmp")

def wayback_urls(domain, timeout, limit=WAYBACK_LIMIT):
    """Historical URLs for the domain from the Wayback CDX API, minus the obvious assets."""
    query = ("https://web.archive.org/cdx/search/cdx?url=" + urllib.parse.quote(domain + "/*")
             + "&output=json&collapse=urlkey&fl=original&limit=" + str(limit))
    try:
        with urllib.request.urlopen(urllib.request.Request(query, headers=_headers()),
                                    timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except Exception as exc:
        return [], f"unavailable ({type(exc).__name__})"
    try:
        rows = json.loads(raw)
    except Exception:
        return [], "unavailable (unreadable answer)"
    if not isinstance(rows, list) or len(rows) < 2:
        return [], "no rows"
    urls = []
    for row in rows[1:]:
        url = (row[0] if isinstance(row, list) and row else "").strip()
        if not url or url.lower().split("?")[0].endswith(ASSET_SUFFIXES):
            continue
        urls.append(url)
    return list(dict.fromkeys(urls)), ""
