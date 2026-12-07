"""reconkit.gf - keep the collected URLs that carry an interesting parameter."""
import shutil
import subprocess

GF_PATTERNS = ("ssrf", "redirect", "sqli", "xss", "lfi", "rce", "idor", "debug_logic")

GF_LIMIT = 200     # how many matched URLs to keep


def gf_filter(urls, patterns=GF_PATTERNS, timeout=60):
    """Run each gf pattern over the URL list and return what matched, plus a note."""
    urls = [url for url in urls if url]
    if not urls:
        return [], "no urls"
    if not shutil.which("gf"):
        return [], "not installed"
    kept = []
    matched = []
    for pattern in patterns:
        try:
            out = subprocess.run(["gf", pattern], input="\n".join(urls),
                                 capture_output=True, text=True, timeout=timeout, check=False)
        except Exception:
            continue
        hits = [line.strip() for line in out.stdout.splitlines() if line.strip()]
        if hits:
            matched.append(f"{pattern} {len(hits)}")
            kept.extend(hits)
    kept = list(dict.fromkeys(kept))[:GF_LIMIT]
    if not kept:
        return [], "no matches"
    return kept, f"{len(kept)} url(s) matched ({', '.join(matched)})"
