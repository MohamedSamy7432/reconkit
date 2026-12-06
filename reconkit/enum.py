"""reconkit.enum - part of the reconkit package."""
import concurrent.futures as futures
import random
import socket
import string
import urllib.request

from .http import _headers, fetch_json
from .util import log, normalise

COMMON_WORDLIST = [
    "www", "api", "app", "dev", "staging", "stage", "test", "admin", "portal",
    "mail", "vpn", "git", "ci", "cdn", "static", "docs", "blog", "shop",
    "dashboard", "internal", "intranet", "beta", "demo", "m", "sso",
]

def from_crtsh(domain, timeout):
    # crt.sh is often slow; give it more room than the other requests.
    data = fetch_json(f"https://crt.sh/?q=%25.{domain}&output=json", max(timeout, 30))
    if not isinstance(data, list):
        return set(), "unavailable"
    names = set()
    for row in data:
        for value in str(row.get("name_value", "")).splitlines():
            clean = normalise(value, domain)
            if clean:
                names.add(clean)
    return names, f"{len(names)} names"

def from_hackertarget(domain, timeout):
    """Optional third-party passive DNS feed (free tier, rate limited)."""
    try:
        req = urllib.request.Request(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            headers=_headers(),
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace")
    except Exception:
        return set(), "unavailable"
    if "error" in text.lower() or "," not in text:
        return set(), "unavailable"
    names = set()
    for line in text.splitlines():
        clean = normalise(line.split(",")[0], domain)
        if clean:
            names.add(clean)
    return names, f"{len(names)} names"

def from_subfinder(domain, timeout):
    """Use the subfinder binary when it is installed."""
    import shutil
    import subprocess

    if not shutil.which("subfinder"):
        return set(), "not installed"
    try:
        out = subprocess.run(
            ["subfinder", "-d", domain, "-silent"],
            capture_output=True, text=True, timeout=max(timeout, 120), check=False,
        )
    except Exception:
        return set(), "failed"
    names = {n for n in (normalise(x, domain) for x in out.stdout.split()) if n}
    return names, f"{len(names)} names"

def wildcard_ip(domain, timeout):
    """Return the address a random, non-existent label resolves to, if any."""
    label = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
    try:
        return socket.gethostbyname(f"{label}.{domain}")
    except socket.gaierror:
        return None
    except Exception:
        return None

def from_bruteforce(domain, wordlist, timeout):
    """Resolve a short built-in wordlist. Skipped when wildcard DNS is on."""
    found = set()

    def check(word):
        name = f"{word}.{domain}"
        try:
            socket.gethostbyname(name)
            return name
        except Exception:
            return None

    with futures.ThreadPoolExecutor(max_workers=20) as pool:
        for result in pool.map(check, wordlist):
            if result:
                found.add(result)
    return found, f"{len(found)} names"

def enumerate_subdomains(domain, sources, timeout, quiet, total_steps=4):
    names = {domain}
    if "crt" in sources:
        found, note = from_crtsh(domain, timeout)
        names |= found
        log(f"1/{total_steps}", f"crt.sh ....... {note}", quiet)
    if "hackertarget" in sources:
        found, note = from_hackertarget(domain, timeout)
        names |= found
        log(f"1/{total_steps}", f"hackertarget . {note}", quiet)
    if "subfinder" in sources:
        found, note = from_subfinder(domain, timeout)
        names |= found
        log(f"1/{total_steps}", f"subfinder .... {note}", quiet)
    if "brute" in sources:
        wildcard = wildcard_ip(domain, timeout)
        if wildcard:
            log(f"1/{total_steps}", f"wildcard DNS . yes (*.{domain} -> {wildcard}), brute skipped", quiet)
        else:
            found, note = from_bruteforce(domain, COMMON_WORDLIST, timeout)
            names |= found
            log(f"1/{total_steps}", f"brute ........ {note}", quiet)
    return sorted(names)
