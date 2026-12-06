#!/usr/bin/env python3
"""reconkit - small passive/active recon helper for a single domain.

Pipeline: enumerate subdomains -> resolve -> probe HTTP(S) -> fingerprint the stack
-> scan a few TCP ports -> optionally run nuclei, then print one summary
(and optionally write JSON).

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

USER_AGENT = "reconkit/1.1 (+authorised security testing)"
VERSION = "1.1"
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
    tech: list = field(default_factory=list)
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


# --------------------------------------------------------------------------- #
# technology fingerprinting
# --------------------------------------------------------------------------- #
# These are heuristics read from what the server already sends back: the Server
# header, X-Powered-By, other response headers, Set-Cookie names and the first
# part of the page body. No extra requests, no guessing beyond the markers below.
SERVER_TECH = [
    ("nginx", "nginx"), ("apache", "Apache"), ("litespeed", "LiteSpeed"),
    ("microsoft-iis", "IIS"), ("caddy", "Caddy"), ("openresty", "OpenResty"),
    ("gunicorn", "gunicorn"), ("uvicorn", "uvicorn"), ("werkzeug", "Werkzeug"),
    ("kestrel", "Kestrel"), ("vercel", "Vercel"), ("cloudflare", "Cloudflare"),
    ("netlify", "Netlify"), ("github.com", "GitHub Pages"),
    ("amazons3", "Amazon S3"), ("envoy", "Envoy"), ("google frontend", "Google"),
]
POWERED_TECH = [
    ("php", "PHP"), ("express", "Express"), ("asp.net", "ASP.NET"),
    ("next.js", "Next.js"), ("nuxt", "Nuxt"), ("flask", "Flask"),
    ("django", "Django"), ("phusion passenger", "Rails"), ("rails", "Rails"),
    ("servlet", "Java"), ("plone", "Plone"),
]
HEADER_TECH = [
    ("cf-ray:", "Cloudflare"), ("cf-cache-status:", "Cloudflare"),
    ("x-vercel-", "Vercel"), ("x-nextjs-", "Next.js"),
    ("x-nf-", "Netlify"), ("x-netlify-", "Netlify"),
    ("x-served-by:", "Fastly"), ("x-fastly-", "Fastly"),
    ("x-akamai-", "Akamai"), ("akamai-grn:", "Akamai"),
    ("x-amz-cf-", "AWS CloudFront"), ("x-amzn-", "AWS"),
    ("x-azure-", "Azure"), ("x-msedge-", "Azure"),
    ("x-github-request-id:", "GitHub"),
    ("x-drupal-cache:", "Drupal"), ("x-shopify-", "Shopify"),
]
COOKIE_TECH = [
    ("phpsessid", "PHP"), ("jsessionid", "Java"),
    ("asp.net_sessionid", "ASP.NET"), (".aspxauth", "ASP.NET"),
    ("laravel_session", "Laravel"), ("xsrf-token", "Laravel"),
    ("csrftoken", "Django"), ("connect.sid", "Express"),
    ("_rails", "Rails"), ("_session_id", "Rails"),
    ("wordpress_", "WordPress"), ("wp-settings", "WordPress"),
    ("_shopify", "Shopify"), ("__cf", "Cloudflare"),
    ("cf_clearance", "Cloudflare"), ("_ga", "Google Analytics"),
]
BODY_TECH = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"drupal-settings-json|sites/default/files", "Drupal"),
    (r"content=\"joomla|/media/jui/", "Joomla"),
    (r"__next_data__|/_next/static", "Next.js"),
    (r"__nuxt__|/_nuxt/", "Nuxt"),
    (r"data-reactroot|react-dom|__react", "React"),
    (r"data-v-[0-9a-f]{8}|__vue__", "Vue.js"),
    (r"ng-version=|ng-app=", "Angular"),
    (r"svelte-[0-9a-z]{6}", "Svelte"),
    (r"jquery(\.min)?\.js", "jQuery"),
    (r"bootstrap(\.min)?\.(css|js)", "Bootstrap"),
    (r"tailwind(css)?(\.min)?\.(css|js)", "Tailwind CSS"),
    (r"googletagmanager\.com|gtag\(", "Google Analytics"),
    (r"fonts\.googleapis\.com", "Google Fonts"),
    (r"cdn\.shopify\.com", "Shopify"),
    (r"static\.wixstatic\.com", "Wix"),
    (r"static1\.squarespace\.com", "Squarespace"),
    (r"google\.com/recaptcha", "reCAPTCHA"),
    (r"cloudflareinsights\.com|/cdn-cgi/", "Cloudflare"),
]


def detect_tech(headers, cookies, body):
    """Return an ordered, de-duplicated list of stack markers for one response."""
    server = (headers.get("Server") or "").lower()
    powered = (headers.get("X-Powered-By") or "").lower()
    header_blob = "\n".join(f"{k.lower()}: {v}".lower() for k, v in headers.items())
    cookie_blob = "\n".join(str(c).split("=")[0].strip().lower() for c in cookies)
    body_blob = (body or "").lower()[:60000]
    found = []

    def add(label):
        if label not in found:
            found.append(label)

    for needle, label in SERVER_TECH:
        if needle in server:
            add(label)
    for needle, label in POWERED_TECH:
        if needle in powered:
            add(label)
    for needle, label in HEADER_TECH:
        if needle in header_blob:
            add(label)
    for prefix, label in COOKIE_TECH:
        if any(name.startswith(prefix) for name in cookie_blob.splitlines() if name):
            add(label)
    for pattern, label in BODY_TECH:
        if body_blob and re.search(pattern, body_blob, re.I):
            add(label)
    return found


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
                host.tech = detect_tech(
                    resp.headers, resp.headers.get_all("Set-Cookie") or [], body
                )
                return host
        except urllib.error.HTTPError as exc:
            host.status = exc.code
            host.scheme = scheme
            host.server = exc.headers.get("Server", "") if exc.headers else ""
            host.final_url = url
            host.title = ""
            try:
                body = exc.read(65536).decode("utf-8", "replace")
            except Exception:
                body = ""
            if exc.headers:
                host.tech = detect_tech(
                    exc.headers, exc.headers.get_all("Set-Cookie") or [], body
                )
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
# 5. nuclei (optional)
# --------------------------------------------------------------------------- #
def nuclei_version(binary):
    import subprocess

    try:
        out = subprocess.run([binary, "-version"], capture_output=True, text=True, timeout=30)
    except Exception:
        return ""
    text = (out.stdout or "") + (out.stderr or "")
    match = re.search(r"Nuclei Engine Version:\s*(\S+)", text)
    return match.group(1) if match else ""


def run_nuclei(urls, limit_seconds):
    """Run nuclei with its default templates against the live URLs.

    Returns (findings, note, version). A missing binary is not an error: the
    rest of the scan has already finished and the note says how to install it.
    """
    import shutil
    import subprocess

    binary = shutil.which("nuclei")
    if not binary:
        return [], ("not installed - skipping "
                    "(install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)"), ""
    version = nuclei_version(binary)
    if not urls:
        return [], "no live host to scan", version

    cmd = [binary, "-jsonl", "-silent", "-no-color", "-duc", "-retries", "1", "-timeout", "5"]
    for url in urls:
        cmd += ["-u", url]
    findings = []
    note = f"scanning {len(urls)} url(s)"
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        out, _ = proc.communicate(timeout=limit_seconds)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        note = f"stopped after {limit_seconds:.0f}s"
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        info = row.get("info") or {}
        findings.append({
            "template": row.get("template-id", ""),
            "name": info.get("name", ""),
            "severity": (info.get("severity") or "").lower(),
            "matched_at": row.get("matched-at") or row.get("host", ""),
            "type": row.get("type", ""),
        })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order.get(f["severity"], 5), f["template"]))
    if not note.startswith("stopped"):
        note = f"{len(findings)} finding(s)"
    return findings, note, version


# --------------------------------------------------------------------------- #
# reporting
# --------------------------------------------------------------------------- #
def print_summary(domain, hosts, ports, elapsed, nuclei=None):
    width = max([len(h.name) for h in hosts] + [12])
    tech_width = 28
    print()
    print(f"reconkit - {domain} - {len(hosts)} host(s) - {elapsed:.1f}s")
    print()
    print(f"{'HOST':<{width}}  {'STATUS':>6}  {'SCHEME':<6}  {'SERVER':<12}  "
          f"{'TECH':<{tech_width}}  TITLE")
    print("-" * (width + tech_width + 64))
    for host in hosts:
        status = str(host.status) if host.status else "-"
        server = (host.server or "-")[:12]
        tech = ", ".join(host.tech) if host.tech else "-"
        if len(tech) > tech_width:
            tech = tech[: tech_width - 3] + "..."
        title = host.title or host.error or "-"
        print(f"{host.name:<{width}}  {status:>6}  {(host.scheme or '-'):<6}  {server:<12}  "
              f"{tech:<{tech_width}}  {title}")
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
    line = f"summary: {alive}/{len(hosts)} alive, {sum(len(h.ports) for h in hosts)} open port(s)"
    if nuclei and nuclei.get("ran"):
        if nuclei.get("installed"):
            line += f", {len(nuclei['findings'])} nuclei finding(s)"
        else:
            line += ", nuclei skipped (not installed)"
    print()
    print(line)

    with_tech = [h for h in hosts if h.tech]
    if with_tech:
        print()
        print("TECH STACK")
        print("-" * min(100, width + 2 + 60))
        for host in with_tech:
            print(f"{host.name:<{width}}  {', '.join(host.tech)}")

    if nuclei and nuclei.get("ran") and not nuclei.get("installed"):
        print()
        print("NUCLEI")
        print("-" * 40)
        print("skipped: nuclei is not installed (install command in the README)")
    elif nuclei and nuclei.get("ran"):
        label = f"NUCLEI FINDINGS (nuclei {nuclei.get('version') or ''})".replace(" )", ")")
        print()
        print(label)
        print("-" * min(100, max(len(label), 40)))
        if nuclei["findings"]:
            for finding in nuclei["findings"]:
                print(f"[{finding['severity'] or 'unknown'}] {finding['template']}: "
                      f"{finding['name']} - {finding['matched_at']}")
        else:
            print("none")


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
    parser.add_argument("--nuclei", action="store_true",
                        help="also run nuclei against the live hosts with its default templates")
    parser.add_argument("--nuclei-timeout", type=float, default=300,
                        help="overall limit for the nuclei run in seconds (default: 300)")
    parser.add_argument("-o", "--json-out", help="write the full result to this JSON file")
    parser.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    started = time.time()
    ports = [int(p) for p in args.ports.split(",") if p.strip().isdigit()] if args.ports else []
    total_steps = 5 if (args.nuclei and not args.enum_only) else 4

    if args.hosts_file:
        with open(args.hosts_file, encoding="utf-8") as handle:
            names = sorted({line.strip().lower() for line in handle if line.strip()})
        domain = args.hosts_file
        log(f"1/{total_steps}", f"{len(names)} host(s) read from {args.hosts_file}", args.quiet)
    else:
        domain = args.domain.strip().lower().strip(".")
        sources = [s.strip() for s in args.sources.split(",") if s.strip()]
        names = enumerate_subdomains(domain, sources, args.timeout, args.quiet, total_steps)
        log(f"1/{total_steps}", f"total ........ {len(names)} host(s) (base domain included)", args.quiet)

    if args.limit and len(names) > args.limit:
        names = names[: args.limit]
        log(f"1/{total_steps}", f"limit ........ probing the first {args.limit} hosts", args.quiet)

    if args.enum_only:
        for name in names:
            print(name)
        if not args.quiet:
            print()
            print("[*] enum-only: stopping after enumeration - no probe, no port scan, "
                  "no technology fingerprint, no nuclei" + ("" if args.nuclei else ""))
        return 0

    log(f"2/{total_steps}", f"resolving {len(names)} host(s)", args.quiet)
    resolved = resolve(names, args.threads)
    hosts = [Host(name=n, ip=resolved[n]) for n in names]
    unresolved = [h.name for h in hosts if not h.ip]
    if unresolved:
        log(f"2/{total_steps}", f"{len(unresolved)} did not resolve", args.quiet)

    log(f"3/{total_steps}", "probing http and https", args.quiet)
    with futures.ThreadPoolExecutor(max_workers=args.threads) as pool:
        hosts = list(pool.map(lambda h: http_probe(h, h.ip, args.timeout), hosts))

    if ports:
        log(f"4/{total_steps}", f"scanning {len(ports)} port(s): {args.ports}", args.quiet)
        for host in hosts:
            if host.ip:
                host.ports = scan_ports(host.ip, ports, min(args.timeout, 2.0), args.threads)
    else:
        log(f"4/{total_steps}", "port scan skipped", args.quiet)

    nuclei_result = {"ran": False, "installed": False, "version": "", "findings": []}
    if args.nuclei:
        live_urls = [f"{h.scheme or 'https'}://{h.name}/" for h in hosts if h.alive]
        findings, note, version = run_nuclei(live_urls, args.nuclei_timeout)
        nuclei_result = {
            "ran": True,
            "installed": bool(version) or "not installed" not in note,
            "version": version,
            "findings": findings,
        }
        log(f"5/{total_steps}", f"nuclei ....... {note}", args.quiet)

    print_summary(domain, hosts, ports, time.time() - started, nuclei_result)

    if args.json_out:
        payload = {
            "target": domain,
            "tool": {"name": "reconkit", "version": VERSION},
            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "ports_tested": ports,
            "hosts": [asdict(h) for h in hosts],
            "nuclei": nuclei_result,
        }
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        log("out", f"json written to {args.json_out}", args.quiet)
    return 0


if __name__ == "__main__":
    sys.exit(main())
