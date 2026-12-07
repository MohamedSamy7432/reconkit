"""reconkit.katana - crawl the live hosts with katana."""
import shutil
import subprocess

KATANA_LIMIT = 200     # how many crawled URLs to keep

KATANA_PROBE = 25      # how many of those to put in front of the probe list

KATANA_SEEDS = 5       # how many seeds to hand katana in one run


def katana_urls(seeds, timeout, limit=KATANA_LIMIT, depth=1):
    """URLs katana found by crawling the seeds; a note when it could not run."""
    if not seeds:
        return [], "no seeds"
    if not shutil.which("katana"):
        return [], "not installed"
    args = ["katana", "-silent", "-d", str(max(1, min(int(depth or 1), 3))),
            "-rl", "20", "-timeout", str(int(max(timeout, 5)))]
    for seed in seeds[:KATANA_SEEDS]:
        args += ["-u", seed]
    try:
        out = subprocess.run(args, capture_output=True, text=True,
                             timeout=max(timeout * 20, 180), check=False)
    except Exception:
        return [], "failed"
    urls = [line.strip() for line in out.stdout.splitlines()
            if line.strip().lower().startswith("http")]
    return list(dict.fromkeys(urls))[:limit], ""
