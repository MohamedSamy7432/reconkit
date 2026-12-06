"""reconkit.params - part of the reconkit package."""
import concurrent.futures as futures

from .http import _snapshot

PARAM_NAMES = """id page user user_id file path url redirect next q s search cat category product
item order debug admin test lang view action cmd exec template include dir download doc name email
token api_key key callback host target ref type mode format sort filter limit offset role uid pid
cid mid slug code message comment content data json xml src dest from to""".split()

PARAM_VALUE = "reconkit1"

PARAM_MAX_URLS = 5

PARAM_MAX_WORKERS = 5

def param_scan(urls, timeout, threads, quiet=False):
    """Add ?name=value to each URL and keep the names that change the answer.

    Each URL is requested twice first. If those two identical requests differ,
    the page is dynamic and no parameter comparison is made for it, so a
    rotating nonce cannot look like a finding.
    """
    found, notes = [], []
    workers = max(1, min(threads, PARAM_MAX_WORKERS))
    for url in urls:
        first = _snapshot(url, timeout)
        second = _snapshot(url, timeout)
        if first["error"] or first["status"] == 0:
            continue
        if first["fingerprint"] != second["fingerprint"] or first["status"] != second["status"]:
            notes.append(f"{url}: changes between two identical requests, comparison skipped")
            continue
        joiner = "&" if "?" in url else "?"

        def probe(name, base=url, sep=joiner):
            return name, _snapshot(f"{base}{sep}{name}={PARAM_VALUE}", timeout)

        pool = futures.ThreadPoolExecutor(max_workers=workers)
        pending = [pool.submit(probe, name) for name in PARAM_NAMES]
        try:
            for future in futures.as_completed(pending):
                name, row = future.result()
                if row["error"]:
                    continue
                if row["status"] in (429, 503):
                    notes.append("stopped on HTTP 429/503 while probing parameters")
                    return found, "; ".join(dict.fromkeys(notes))
                if row["status"] == first["status"] and row["fingerprint"] == first["fingerprint"]:
                    continue
                found.append({"url": url, "param": name,
                              "baseline": f"{first['status']} {first['size']}B",
                              "with_param": f"{row['status']} {row['size']}B",
                              "changed": "status" if row["status"] != first["status"] else "body"})
        finally:
            for future in pending:
                future.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
    return found, "; ".join(dict.fromkeys(notes))
