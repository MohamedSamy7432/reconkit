"""reconkit.gau - URL discovery through gau (Wayback plus Common Crawl)."""
import shutil
import subprocess

from .wayback import ASSET_SUFFIXES

GAU_LIMIT = 300     # how many URLs to keep from gau

GAU_PROBE = 25      # how many of those to put in front of the probe list


def gau_urls(domain, timeout, limit=GAU_LIMIT):
    """Historical URLs for the domain from gau, minus the obvious assets.

    Returns the URL list and a note. gau is optional: when the binary is not
    installed the step is skipped and the rest of the scan carries on.
    """
    if not shutil.which("gau"):
        return [], "not installed"
    args = ["gau", "--threads", "2", "--timeout", str(int(max(timeout, 10))), domain]
    try:
        out = subprocess.run(args, capture_output=True, text=True,
                             timeout=max(timeout, 180), check=False)
    except Exception:
        return [], "failed"
    urls = []
    for line in out.stdout.splitlines():
        url = line.strip()
        if not url or not url.lower().startswith("http"):
            continue
        if url.lower().split("?")[0].endswith(ASSET_SUFFIXES):
            continue
        urls.append(url)
    return list(dict.fromkeys(urls))[:limit], ""
