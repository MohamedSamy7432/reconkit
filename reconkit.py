#!/usr/bin/env python3
"""reconkit - small passive/active recon helper for a single domain.

Pipeline: enumerate subdomains -> resolve -> probe HTTP(S) -> scan a few TCP ports,
then print one summary table (and optionally write JSON).

Standard library only. Use it only on domains you own or are authorised to test.
"""

import argparse
import concurrent.futures as futures
import json
import random
import re
import socket
import ssl
import string
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, asdict

USER_AGENT = "reconkit/1.0 (+authorised security testing)"
DEFAULT_PORTS = "80,443"
COMMON_WORDLIST = [
    "www", "api", "app", "dev", "staging", "stage", "test", "admin", "portal",
    "mail", "vpn", "git", "ci", "cdn", "static", "docs", "blog", "shop",
    "dashboard", "internal", "intranet", "beta", "demo", "m", "sso",
]


# --------------------------------------------------------------------------- #
# data model
# --------------------------------------------------------------------------- #
@dataclass
class Host:
    name: str
    ip: str = ""
    status: int = 0
    scheme: str = ""
    server: str = ""
    title: str = ""
    final_url: str = ""
    error: str = ""
    ports: list = field(default_factory=list)

    @property
    def alive(self):
        return bool(self.status)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def log(step, message, quiet=False):
    if not quiet:
        print(f"[{step}] {message}", flush=True)


def fetch_json(url, timeout, retries=2):
    """GET a JSON document, returning None on any failure."""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    return None


def normalise(name, domain):
    name = name.strip().lower().strip(".")
    if name.startswith("*."):
        name = name[2:]
    if name.endswith("." + domain) or name == domain:
        return name
    return None


# --------------------------------------------------------------------------- #
# 1. subdomain enumeration
# --------------------------------------------------------------------------- #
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
            headers={"User-Agent": USER_AGENT},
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


def enumerate_subdomains(domain, sources, timeout, quiet):
    names = {domain}
    if "crt" in sources:
        found, note = from_crtsh(domain, timeout)
        names |= found
        log("1/4", f"crt.sh ....... {note}", quiet)
    if "hackertarget" in sources:
        found, note = from_hackertarget(domain, timeout)
        names |= found
        log("1/4", f"hackertarget . {note}", quiet)
    if "subfinder" in sources:
        found, note = from_subfinder(domain, timeout)
        names |= found
        log("1/4", f"subfinder .... {note}", quiet)
    if "brute" in sources:
        wildcard = wildcard_ip(domain, timeout)
        if wildcard:
            log("1/4", f"wildcard DNS . yes (*.{domain} -> {wildcard}), brute skipped", quiet)
        else:
            found, note = from_bruteforce(domain, COMMON_WORDLIST, timeout)
            names |= found
            log("1/4", f"brute ........ {note}", quiet)
    return sorted(names)


# --------------------------------------------------------------------------- #
# 2. resolution
# --------------------------------------------------------------------------- #
def resolve(hosts, threads):
    def one(name):
        try:
            return name, socket.gethostbyname(name)
        except Exception:
            return name, ""

    with futures.ThreadPoolExecutor(max_workers=threads) as pool:
        return dict(pool.map(one, hosts))


# --------------------------------------------------------------------------- #
# 3. http probe
# --------------------------------------------------------------------------- #
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def http_probe(host, ip, timeout):
    """Try HTTPS then HTTP, keep the first answer, and record what it said."""
    if not ip:
        host.error = "does not resolve"
        return host
    context = ssl.create_default_context()
    for scheme in ("https", "http"):
        url = f"{scheme}://{host.name}/"
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
                body = resp.read(65536).decode("utf-8", "replace")
                host.status = resp.status
                host.scheme = scheme
                host.server = resp.headers.get("Server", "")
                host.final_url = resp.geturl()
                match = TITLE_RE.search(body)
                if match:
                    host.title = " ".join(match.group(1).split())[:70]
                return host
        except urllib.error.HTTPError as exc:
            host.status = exc.code
            host.scheme = scheme
            host.server = exc.headers.get("Server", "") if exc.headers else ""
            host.final_url = url
            host.title = ""
            return host
        except ssl.SSLError as exc:
            host.error = f"tls error ({exc.reason or 'handshake'})"
        except Exception as exc:
            host.error = type(exc).__name__
    return host


# --------------------------------------------------------------------------- #
# 4. port scan
# --------------------------------------------------------------------------- #
def scan_ports(ip, ports, timeout, threads):
    open_ports = []

    def check(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return port
        except Exception:
            return None

    with futures.ThreadPoolExecutor(max_workers=min(threads, max(1, len(ports)))) as pool:
        for port in pool.map(check, ports):
            if port:
                open_ports.append(port)
    return sorted(open_ports)


# --------------------------------------------------------------------------- #
# reporting
# --------------------------------------------------------------------------- #
def print_summary(domain, hosts, ports, elapsed):
    width = max([len(h.name) for h in hosts] + [12])
    print()
    print(f"reconkit - {domain} - {len(hosts)} host(s) - {elapsed:.1f}s")
    print()
    print(f"{'HOST':<{width}}  {'STATUS':>6}  {'SCHEME':<6}  {'SERVER':<12}  TITLE")
    print("-" * (width + 62))
    for host in hosts:
        status = str(host.status) if host.status else "-"
        server = (host.server or "-")[:12]
        title = host.title or host.error or "-"
        print(f"{host.name:<{width}}  {status:>6}  {(host.scheme or '-'):<6}  {server:<12}  {title}")
    if ports:
        print()
        print(f"{'HOST':<{width}}  OPEN TCP PORTS")
        print("-" * (width + 20))
        for host in hosts:
            if host.ports:
                print(f"{host.name:<{width}}  {', '.join(str(p) for p in host.ports)}")
            elif host.ip:
                print(f"{host.name:<{width}}  none of {','.join(str(p) for p in ports)}")
    alive = sum(1 for h in hosts if h.alive)
    print()
    print(f"summary: {alive}/{len(hosts)} alive, {sum(len(h.ports) for h in hosts)} open port(s)")


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="reconkit",
        description="Enumerate subdomains, probe live hosts, scan a few TCP ports "
                    "and print one summary. Only test domains you own or are authorised to test.",
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("-d", "--domain", help="domain to start from, e.g. example.com")
    target.add_argument("-f", "--hosts-file", help="file with one host per line; skips enumeration")
    parser.add_argument("--sources", default="crt,brute",
                        help="comma list: crt, brute, subfinder, hackertarget (default: crt,brute)")
    parser.add_argument("-p", "--ports", default=DEFAULT_PORTS,
                        help=f"comma list of TCP ports to test (default: {DEFAULT_PORTS}); use '' to skip")
    parser.add_argument("-t", "--threads", type=int, default=20, help="worker threads (default: 20)")
    parser.add_argument("--timeout", type=float, default=5.0, help="per-request timeout in seconds (default: 5)")
    parser.add_argument("--limit", type=int, default=200, help="max hosts to probe (default: 200)")
    parser.add_argument("--enum-only", action="store_true", help="list subdomains and stop")
    parser.add_argument("-o", "--json-out", help="write the full result to this JSON file")
    parser.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    started = time.time()
    ports = [int(p) for p in args.ports.split(",") if p.strip().isdigit()] if args.ports else []

    if args.hosts_file:
        with open(args.hosts_file, encoding="utf-8") as handle:
            names = sorted({line.strip().lower() for line in handle if line.strip()})
        domain = args.hosts_file
        log("1/4", f"{len(names)} host(s) read from {args.hosts_file}", args.quiet)
    else:
        domain = args.domain.strip().lower().strip(".")
        sources = [s.strip() for s in args.sources.split(",") if s.strip()]
        names = enumerate_subdomains(domain, sources, args.timeout, args.quiet)
        log("1/4", f"total ........ {len(names)} host(s) (base domain included)", args.quiet)

    if args.limit and len(names) > args.limit:
        names = names[: args.limit]
        log("1/4", f"limit ........ probing the first {args.limit} hosts", args.quiet)

    if args.enum_only:
        for name in names:
            print(name)
        return 0

    log("2/4", f"resolving {len(names)} host(s)", args.quiet)
    resolved = resolve(names, args.threads)
    hosts = [Host(name=n, ip=resolved[n]) for n in names]
    unresolved = [h.name for h in hosts if not h.ip]
    if unresolved:
        log("2/4", f"{len(unresolved)} did not resolve", args.quiet)

    log("3/4", "probing http and https", args.quiet)
    with futures.ThreadPoolExecutor(max_workers=args.threads) as pool:
        hosts = list(pool.map(lambda h: http_probe(h, h.ip, args.timeout), hosts))

    if ports:
        log("4/4", f"scanning {len(ports)} port(s): {args.ports}", args.quiet)
        for host in hosts:
            if host.ip:
                host.ports = scan_ports(host.ip, ports, min(args.timeout, 2.0), args.threads)
    else:
        log("4/4", "port scan skipped", args.quiet)

    print_summary(domain, hosts, ports, time.time() - started)

    if args.json_out:
        payload = {
            "target": domain,
            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "ports_tested": ports,
            "hosts": [asdict(h) for h in hosts],
        }
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        log("out", f"json written to {args.json_out}", args.quiet)
    return 0


if __name__ == "__main__":
    sys.exit(main())
