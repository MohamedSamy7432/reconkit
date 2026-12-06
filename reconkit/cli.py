"""reconkit.cli - part of the reconkit package."""
import argparse
import concurrent.futures as futures
import json
import sys
import time
import urllib.parse
from dataclasses import asdict

from . import http, util
from .__init__ import DEFAULT_PORTS, VERSION
from .checks import CHECK_TIMEOUT, discover_urls, run_checks
from .dirs import dir_brute, load_wordlist
from .enum import enumerate_subdomains
from .exposed import EXPOSED_PATHS, exposed_scan
from .js import js_scan
from .nuclei import run_nuclei
from .params import PARAM_MAX_URLS, PARAM_NAMES, param_scan
from .ports import scan_ports
from .probe import Host, http_probe, resolve
from .report import print_summary, rank_results, write_reports
from .util import log
from .wayback import WAYBACK_PROBE, wayback_urls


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
    parser.add_argument("--dir-brute", action="store_true",
                        help="also request common paths on each live host (bundled list, "
                             "override with --dir-wordlist)")
    parser.add_argument("--dir-wordlist",
                        help="file of paths, one per line, to use instead of the bundled list")
    parser.add_argument("--params", action="store_true",
                        help="probe common parameter names on live pages and report the ones "
                             "that change the response")
    parser.add_argument("--exposed", action="store_true",
                        help="check well-known sensitive files (.git/HEAD, .env, backups) and keep "
                             "only the ones whose content really matches")
    parser.add_argument("--checks", action="store_true",
                        help="verify common web issues on the live pages: error-based SQLi, reflected "
                             "XSS, local file inclusion, open redirect and login forms (GET only, "
                             "nothing is written or submitted)")
    parser.add_argument("--verbose", action="store_true",
                        help="timestamp every step (--quiet still wins)")
    parser.add_argument("--version", action="version",
                        version="%(prog)s " + VERSION)
    parser.add_argument("--ctf", action="store_true",
                        help="CTF mode: turn on path brute, parameters, exposed files, checks and "
                             "nuclei, and rank what was found at the top of the summary")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="seconds to wait before each request, to keep the rate low (default: 0)")
    parser.add_argument("--wayback", action="store_true",
                        help="pull historical URLs for the domain from the Wayback CDX API and probe them")
    parser.add_argument("--js", action="store_true",
                        help="read the site's own JavaScript for endpoints and likely secrets")
    parser.add_argument("-H", "--header", action="append", default=[], metavar="NAME: VALUE",
                        help="extra request header, repeatable (e.g. -H 'Authorization: Bearer ...')")
    parser.add_argument("--cookie", default="",
                        help="cookie header to send with every request, e.g. 'session=...'")
    parser.add_argument("--no-report", action="store_true",
                        help="do not write the HTML and markdown report (written by default)")
    parser.add_argument("--nuclei", action="store_true",
                        help="also run nuclei against the live hosts with its default templates")
    parser.add_argument("--nuclei-timeout", type=float, default=300,
                        help="overall limit for the nuclei run in seconds (default: 300)")
    parser.add_argument("-o", "--json-out", help="write the full result to this JSON file")
    parser.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    return parser.parse_args(argv)

def _run(argv=None):
    args = parse_args(argv)
    started = time.time()
    http.RATE_DELAY = max(0.0, args.delay)
    util.VERBOSE = bool(args.verbose) and not args.quiet
    for raw in args.header or []:
        name, _, value = raw.partition(":")
        if name.strip() and value.strip():
            http.REQUEST_HEADERS[name.strip()] = value.strip()
    if args.cookie.strip():
        http.REQUEST_HEADERS["Cookie"] = args.cookie.strip()
    if args.ctf:
        args.dir_brute = args.params = args.exposed = args.checks = args.nuclei = True
    ports = [int(p) for p in args.ports.split(",") if p.strip().isdigit()] if args.ports else []
    total_steps = 4
    for wanted in (args.dir_brute, args.params, args.exposed, args.checks, args.nuclei):
        if wanted and not args.enum_only:
            total_steps += 1
    if (args.params or args.checks) and not args.enum_only:
        total_steps += 1    # link discovery
    if args.wayback and not args.enum_only:
        total_steps += 1
    if args.js and not args.enum_only:
        total_steps += 1
    step = 4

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

    dirs = None
    if args.dir_brute:
        wordlist = load_wordlist(args.dir_wordlist)
        live = [h for h in hosts if h.alive and h.status not in (403, 429, 503)]
        if len(live) < sum(1 for h in hosts if h.alive):
            log(f"{step + 1}/{total_steps}",
                "dirs ......... skipped a host that answered 403/429 at probe time (blocked)", args.quiet)
        dirs, dir_note = dir_brute(live, wordlist, min(args.timeout, 3.0), args.threads, args.quiet)
        step += 1
        note = f" ({dir_note})" if dir_note else ""
        log(f"{step}/{total_steps}",
            f"dirs ......... {len(wordlist)} path(s) x {len(live)} host(s) -> {len(dirs)} found{note}",
            args.quiet)

    params = None
    seed_urls = [f"{h.scheme or 'https'}://{h.name}/" for h in hosts
                 if h.alive and h.status not in (403, 429, 503)]
    check_urls = seed_urls
    if seed_urls and (args.params or args.checks):
        check_urls = discover_urls(seed_urls, min(args.timeout, CHECK_TIMEOUT))
        step += 1
        log(f"{step}/{total_steps}",
            f"links ........ {len(check_urls) - len(seed_urls)} extra page(s) linked from the front page",
            args.quiet)

    wayback = None
    if args.wayback and not args.enum_only:
        history, wb_note = wayback_urls(domain, max(args.timeout, 10))
        wayback = []
        for url in history[:WAYBACK_PROBE]:
            seen = sorted(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query))
            wayback.append({"url": url, "params": seen})
        same = {urllib.parse.urlsplit(u).netloc for u in seed_urls}
        extra = [row["url"] for row in wayback
                 if urllib.parse.urlsplit(row["url"]).netloc in same]
        check_urls = list(dict.fromkeys(list(check_urls) + extra))[:40]
        step += 1
        note = f" ({wb_note})" if wb_note else ""
        log(f"{step}/{total_steps}",
            f"wayback ...... {len(history)} historical url(s), {len(wayback)} kept, "
            f"{len(extra)} added to the probe list{note}", args.quiet)

    js = None
    if args.js and not args.enum_only:
        js = js_scan(check_urls[:5], min(args.timeout, CHECK_TIMEOUT))
        base = seed_urls[0].rstrip("/") if seed_urls else ""
        for endpoint in js["endpoints"]:
            if endpoint.startswith("/") and base:
                candidate = base + endpoint
                if candidate not in check_urls:
                    check_urls.append(candidate)
        check_urls = check_urls[:40]
        step += 1
        log(f"{step}/{total_steps}",
            f"javascript ... {len(js['files'])} file(s) -> {len(js['endpoints'])} endpoint(s), "
            f"{len(js['secrets'])} secret-shaped string(s)", args.quiet)

    if args.params:
        targets = list(check_urls)
        for row in (dirs or []):
            if row["status"] == 200:
                targets.append(f"https://{row['host']}{row['path']}")
        targets = list(dict.fromkeys(targets))[:PARAM_MAX_URLS]
        params, param_note = param_scan(targets, min(args.timeout, 3.0), args.threads, args.quiet)
        step += 1
        note = f" ({param_note})" if param_note else ""
        log(f"{step}/{total_steps}",
            f"params ....... {len(targets)} url(s) x {len(PARAM_NAMES)} names -> {len(params)} changed{note}",
            args.quiet)

    exposed = None
    if args.exposed:
        exposed, exposed_note = exposed_scan(
            [h for h in hosts if h.alive and h.status not in (403, 429, 503)], min(args.timeout, 3.0))
        step += 1
        note = f" ({exposed_note})" if exposed_note else ""
        log(f"{step}/{total_steps}",
            f"exposed ...... {len(EXPOSED_PATHS)} path(s) -> {len(exposed)} confirmed{note}", args.quiet)

    checks = None
    if args.checks:
        base_urls = list(check_urls)[:12]
        checks, check_note, pair_count = run_checks(base_urls, params or [],
                                                    min(args.timeout, CHECK_TIMEOUT), args.threads)
        step += 1
        note = f" ({check_note})" if check_note else ""
        log(f"{step}/{total_steps}",
            f"checks ....... {pair_count} url/param pair(s) -> {len(checks)} finding(s){note}", args.quiet)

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
        step += 1
        log(f"{step}/{total_steps}", f"nuclei ....... {note}", args.quiet)

    ranked = rank_results(exposed, checks, dirs, params) if args.ctf else []

    print_summary(domain, hosts, ports, time.time() - started, nuclei_result, dirs, params,
                  exposed, checks, ranked, wayback, js)
    payload = {
        "target": domain,
        "tool": {"name": "reconkit", "version": VERSION},
        "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ports_tested": ports,
        "hosts": [asdict(h) for h in hosts],
        "dirs": dirs or [],
        "params": params or [],
        "exposed": exposed or [],
        "checks": checks or [],
        "ranked": ranked,
        "wayback": wayback,
        "js": js,
        "nuclei": nuclei_result,
    }
    if not args.no_report:
        payload["report"] = write_reports(payload)
        log("out", f"report written to {payload['report']['html']}", args.quiet)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        log("out", f"json written to {args.json_out}", args.quiet)
    return 0


def main(argv=None):
    """Entry point: exit code 0 on success, 1 on an ordinary error, 130 on Ctrl-C."""
    try:
        return _run(argv)
    except KeyboardInterrupt:
        print("\n[*] interrupted - stopping", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 0
    except Exception as exc:                     # no stack trace for ordinary failures
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
