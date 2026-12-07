# reconkit

[![ci](https://github.com/MohamedSamy7432/reconkit/actions/workflows/ci.yml/badge.svg)](https://github.com/MohamedSamy7432/reconkit/actions/workflows/ci.yml)
[![scan](https://github.com/MohamedSamy7432/reconkit/actions/workflows/recon.yml/badge.svg)](https://github.com/MohamedSamy7432/reconkit/actions/workflows/recon.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.9%2B-blue)

A small, honest recon CLI for **authorised** testing: subdomains, alive hosts, open ports,
technology, common paths, parameters that change a response, exposed files, a set of
read-only verification checks, historical URLs from the Wayback Machine, and a look at the
site's own JavaScript. One command, standard library only, and a report you can hand over.

It is built for CTFs, bug bounty recon and lab work. It does not exploit anything, does
not try credentials, and stops when a host asks it to. Two things keep it honest about
that: a scope guard that refuses to touch a host the program does not cover, and a
HackerOne draft command for the finding you confirmed by hand.

## What it does

| Phase | Flag | What you get |
| --- | --- | --- |
| Enumeration | always on | subdomains from crt.sh (with Cert Spotter and OTX fallbacks), HackerTarget, subfinder and an optional brute-force pass |
| Probe | always on | alive hosts, status, server, title, redirect chain |
| Ports | `-p` | which of the ports you listed are open |
| Technology | always on | server, framework and language hints from headers, cookies and body |
| Directories | `--dir-brute` | paths from a bundled list of ~1,600, status and size |
| Parameters | `--params` | names that change the response, with the before and after |
| Exposed files | `--exposed` | `.git/HEAD`, `.env`, backups, confirmed by content |
| Checks | `--checks` | SQLi, reflected XSS, LFI (plus flag files), open redirect, login forms - GET only |
| Wayback | `--wayback` | historical URLs and the parameters seen in them |
| JavaScript | `--js` | endpoints and secret-shaped strings in the site's own scripts, masked |
| Nuclei | `--nuclei` | nuclei findings if nuclei is installed, skipped cleanly if not |
| CTF mode | `--ctf` | all of the above that makes sense on one target, ranked |
| Scope guard | `--scope` | hosts outside the program's scope are listed and never contacted |

## Install

Two ways, both fine:

```bash
# as a package: gives you a `reconkit` command
pip install .

# or straight from the file, no install
python reconkit.py --help
```

Python 3.9 or newer. Runtime uses the standard library only.

## Quick start

```bash
python reconkit.py -d example.com
python reconkit.py -d challenge.example --ctf --delay 0.3
python reconkit.py -f hosts.txt --checks --params --cookie 'session=...' -o scan.json
```

Every run writes a self-contained HTML report and a markdown copy next to you, unless you
pass `--no-report`.

## Staying inside the program's scope

A program's scope is usually a list: bare domains, wildcards, sometimes a full URL or a
host with a port. `--scope` takes that list from a file and decides, for every host the
run turns up, whether it may be touched at all.

```text
# scope.txt - one entry per line, # starts a comment
example.com                 the exact host only
*.shop.example.com          any subdomain, the apex itself is not included
https://api.example.com/v1  a full URL - its host is what counts
203.0.113.10                an IP address, exact
```

```bash
python reconkit.py -d example.com --scope scope.txt --checks --params
```

Hosts an entry covers are enumerated, probed and scanned as usual. Hosts nothing covers
are not resolved, not probed, not port scanned and never sent a request: they are listed
in the console under `SCOPE` and in the report under "Out of scope - never contacted",
each with the reason it was blocked. The rules themselves are printed too, so a host that
was skipped is never a mystery.

A bare domain is not a wildcard. `example.com` allows `example.com` and blocks
`www.example.com`; list both, or use `*.example.com` for the subdomains. That is the
strict reading most programs use, and the one that keeps a scan out of trouble.

The GitHub Actions workflow takes the same list in its `scope` input, comma or newline
separated, and writes it to a file before the run, so a scan started from the Actions tab
is held to the same rule. Leave the field empty and nothing is filtered, exactly as
before. The run summary repeats the entries and lists every blocked host with its reason.

## HackerOne submission draft

`reconkit h1` takes a finding you already confirmed by hand and writes the submission in
the shape HackerOne's form asks for: title, severity, affected asset, summary, steps to
reproduce, proof of concept (request and response), impact, remediation, references.

```json
{
  "title": "Reflected XSS on the search page",
  "severity": "high",
  "asset": "https://shop.example.com/search",
  "weakness": "CWE-79 Cross-site Scripting (XSS) - Reflected",
  "summary": "The q parameter is echoed into the page without encoding.",
  "steps": ["Open https://shop.example.com/search?q=test", "Replace test with the payload"],
  "poc": {"request": "GET /search?q=... HTTP/1.1", "response": "HTTP/1.1 200 OK ..."},
  "impact": "Script runs in the victim's session and can read the cart.",
  "remediation": "Encode the parameter on output.",
  "references": ["https://owasp.org/www-community/attacks/xss/"]
}
```

```bash
python reconkit.py h1 --finding finding.json     # writes hackerone-reflected-xss-....md

python reconkit.py h1 --title "IDOR on an invoice" --severity medium \
  --asset https://api.example.com/invoices/1 \
  --summary "Any signed-in user can read another user's invoice." \
  --steps "Sign in as user A" --steps "Request /invoices/2" \
  --poc "GET /invoices/2 -> 200 with another user's invoice" \
  --impact "Other customers' personal data is readable."
```

Flags win over the file, so one field can be fixed without editing it. Severity has to be
one of HackerOne's (`none`, `low`, `medium`, `high`, `critical`), and the command refuses
to write anything when a section is missing or the proof of concept has no request or no
response: it prints what is missing and exits 1. The output is plain markdown for the
report body. Nothing is submitted for you.

## Crawling deeper, takeovers and watching for changes

Three options from 1.7 that are worth a minute:

- `--depth N` follows `N` link hops from the starting page before the parameter and
  check phases run, so pages that are two clicks in get tested too. `1` is the old
  behaviour, `3` is the ceiling.
- `--seed-url URL` starts the crawl from a page other than the front page, for sites
  whose interesting pages hang off a section index. Same host only.
- `--takeover` resolves each subdomain's CNAME, matches it against a list of service
  fingerprints (GitHub Pages, Heroku, S3, Azure, Shopify, Netlify, Vercel, Fastly and
  more) and only reports a takeover when the page itself answers as an unclaimed
  resource. A CNAME on its own is never reported.
- `--watch` saves a small baseline per domain (`baseline/<target>.json`) and puts a
  CHANGES section at the top of the next run: new subdomain, newly open port, new path,
  new finding. The full report is still written.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `-d, --domain` | - | domain to start from |
| `-f, --hosts-file` | - | file with one host per line; skips enumeration |
| `--scope` | - | scope file; hosts it does not cover are listed in the report and never contacted |
| `--sources` | `crt,brute` | comma list: `crt`, `brute`, `subfinder`, `hackertarget`, `certspotter`, `otx`; `crt` falls back to Cert Spotter and OTX when crt.sh is down |
| `--gau` | off | pull historical URLs with gau (Wayback + Common Crawl) and probe them |
| `--katana` | off | crawl the live hosts with katana and probe what it finds |
| `--gf` | off | keep only the URLs that match a gf pattern (ssrf, redirect, sqli, xss, lfi, rce, idor, debug_logic) |
| `-p, --ports` | `80,443` | TCP ports to test; `""` to skip the port scan |
| `-t, --threads` | `20` | worker threads |
| `--timeout` | `5` | per-request timeout in seconds |
| `--limit` | `200` | max hosts to probe |
| `--enum-only` | off | list subdomains and stop |
| `--dir-brute` | off | request common paths (bundled list) |
| `--dir-wordlist` | - | your own path list |
| `--params` | off | probe common parameter names |
| `--exposed` | off | check well-known sensitive files |
| `--checks` | off | read-only verification checks |
| `--ctf` | off | CTF mode: the useful phases, ranked |
| `--wayback` | off | historical URLs from the Wayback CDX API |
| `--js` | off | endpoints and likely secrets in the site's JavaScript |
| `--depth` | `1` | link hops to follow from the starting page(s), max 3 |
| `--seed-url` | - | crawl from this page instead of the front page, same host only |
| `--takeover` | off | flag subdomains whose CNAME and page both point at an unclaimed service |
| `--watch` | off | compare with the saved baseline and report only what is new |
| `--baseline` | `baseline/<target>.json` | baseline file used by `--watch` |
| `-H, --header` | - | extra request header, repeatable |
| `--cookie` | - | cookie header sent with every request |
| `--delay` | `0` | seconds to wait before each request |
| `--nuclei` | off | run nuclei with its default templates |
| `--nuclei-timeout` | `300` | overall limit for the nuclei run |
| `-o, --json-out` | - | write the full result to this JSON file |
| `-q, --quiet` | off | only print the summary |
| `--verbose` | off | timestamp every step |
| `--version` | - | print the version and exit |
| `--no-report` | off | skip the HTML and markdown report |

## Run it in the cloud (GitHub Actions)

The repo ships a manual workflow, so the scan can run from a GitHub runner with no local
setup: **Actions** -> **recon scan** -> **Run workflow**, type a domain, tick the phases you
want, Run. The summary and the two report files are attached to the run.

![a green recon scan run](docs/run.png)

| Input | Default | Meaning |
| --- | --- | --- |
| `domain` | `appsec-lab.vercel.app` | domain to scan |
| `scope` | empty | hosts to scan, comma or newline separated (`example.com, *.example.com`); empty scans every host found |
| `ports` | `80,443` | ports to test; empty skips the port scan |
| `enum_only` | `false` | only enumerate |
| `dir_brute` | `false` | common paths |
| `params` | `false` | parameter names |
| `exposed` | `false` | sensitive files |
| `checks` | `false` | read-only checks |
| `ctf` | `false` | CTF mode |
| `wayback` | `false` | Wayback URLs |
| `js` | `false` | JavaScript analysis |
| `header` / `cookie` | empty | sent with every request, never printed |
| `delay` | `0` | wait before each request |
| `nuclei` | `false` | run nuclei |

## A real run

From a GitHub runner, `demo.testfire.net` (a public site published to demonstrate
vulnerability detection), GET only, one request per second, no path brute:

```
[1/10] crt.sh ....... 1 names
[2/10] resolving 1 host(s)
[3/10] probing http and https
[4/10] scanning 2 port(s): 80,443
[5/10] links ........ 11 extra page(s) linked from the front page
[6/10] wayback ...... 296 historical url(s), 25 kept, 13 added to the probe list
[7/10] javascript ... 0 file(s) -> 0 endpoint(s), 0 secret-shaped string(s)
[8/10] params ....... 5 url(s) x 63 names -> 2 changed
[9/10] exposed ...... 28 path(s) -> 0 confirmed
[10/10] checks ...... 40 url/param pair(s) -> 3 finding(s)

summary: 1/1 alive, 2 open port(s), 2 parameter(s), 0 exposed file(s), 3 finding(s)
```

and the findings it printed:

```
[xss] http://demo.testfire.net/?content
    payload : "><rkxumbotkrz>
    evidence: ... The requested resource (/static/"><rkxumbotkrz>) is not available ...
[login-form] http://demo.testfire.net/login.jsp
    payload : -
    evidence: <form action="doLogin" method="post" name="login" id="login" ...>
```

Nothing is inferred: every row is something the server actually answered.

## Technology detection

Every live host gets a short stack list, printed as the `TECH` column and again in full
under `TECH STACK`. Nothing extra is requested to build it: the tool reads what the probe
already received.

- **Server and platform** from `Server` and `X-Powered-By` (nginx, Apache, IIS, Caddy,
  gunicorn, uvicorn, Werkzeug, Kestrel, Vercel, Cloudflare, Netlify, Amazon S3 and so on).
- **Framework** from `X-Powered-By` and page markers (PHP, Express, ASP.NET, Next.js, Nuxt,
  Django, Rails, Laravel, Flask, React, Vue, Angular, Svelte, WordPress, Drupal, Joomla).
- **CDN and hosting** from edge headers such as `cf-ray`, `x-vercel-id`, `x-nf-`,
  `x-served-by`, `x-amz-cf-`, `x-akamai-`, `x-github-request-id`.
- **Session technology** from cookie names (`PHPSESSID`, `JSESSIONID`, `ASP.NET_SessionId`,
  `laravel_session`, `csrftoken`, `connect.sid`, `wordpress_*`, `__cf_bm`).

It is a fingerprint, not proof: a marker in a header or a page can be copied by another
stack, so read a hit as "this is what the response looks like", not "this is certainly the
stack". The same list is written to the JSON under each host's `tech` key.

## Nuclei (optional)

`--nuclei` runs [nuclei](https://github.com/projectdiscovery/nuclei) over the live hosts
once the recon is done, and folds its findings into the summary and the JSON. The flag is
off by default; without it the tool makes no extra requests.

```bash
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest   # once
nuclei -update-templates                                                # once
python3 reconkit.py -d appsec-lab.vercel.app --nuclei
```

A real run, against the author's own app, where nuclei reported:

```console
[5/5] nuclei ....... 1 finding(s)
...
summary: 1/1 alive, 2 open port(s), 1 nuclei finding(s)

NUCLEI FINDINGS (nuclei v3.11.1)
--------------------------------------------
[info] vercel-hosting-detect: Vercel Hosting Detected - https://appsec-lab.vercel.app/
```

When nuclei is not installed the run does not fail: the step says so, prints the install
command, and everything else still runs and still writes its JSON.

```console
[5/5] nuclei ....... not installed - skipping (install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)
...
summary: 1/1 alive, 2 open port(s), nuclei skipped (not installed)
```

The findings are whatever templates nuclei has installed; the default set is the one its
own `-update-templates` puts there. `--nuclei-timeout` caps the whole nuclei phase (default
300 seconds) so a large template set cannot stall the run.

## Path brute-force, parameters and exposed files

Three optional phases, each off unless you ask for it.

**`--dir-brute`** requests the bundled list (about 1,600 common paths, in the script itself,
so there is nothing to download) against every live host. `--dir-wordlist my-list.txt` uses
your own file instead, one path per line. A random path is requested first, so a site that
answers everything with a 200 of the same size does not produce a page of fake hits. Only
responses that are not 404/410 are kept, with status, size and redirect target.

**`--params`** adds `?name=reconkit1` for 63 common parameter names (`id`, `page`, `user`,
`file`, `url`, `redirect`, `debug` and so on) to each live page and to the directories that
answered 200, up to five URLs. A parameter is reported only when the status or the body
actually differs from the baseline. Each URL is requested twice first: if those two
identical requests already differ, the page is dynamic and no parameter comparison is made
for it, so a rotating nonce cannot look like a finding.

**`--exposed`** asks for 28 well-known sensitive paths (`.git/HEAD`, `.git/config`, `.env`,
`config.php.bak`, `wp-config.php.bak`, `backup.zip`, `backup.sql`, `.DS_Store`, `.htpasswd`,
`id_rsa`, `.aws/credentials`, `phpinfo.php` and similar). A 200 alone is not reported: the
body has to look like the file that was asked for (`.git/HEAD` starts with `ref:`, a zip
starts with `PK`, an `.env` has `KEY=` lines). Anything that answers 200 without matching
content is listed as a note, never as a finding.

All three respect the same limits: at most 10 worker threads, a 3 second timeout per
request, an early stop on HTTP 429, and an early stop when the same 403/429/503 block page
keeps coming back. When most answers from a host are a block page, that host's results are
dropped and the run says so instead of reporting the block page as a directory.

## Verification checks

`--checks` looks for a handful of common web issues on the live pages, read-only. Every
request is a GET; nothing is written, uploaded, executed or submitted, and no credentials
are ever tried. It runs against up to 40 (url, parameter) pairs, taking the parameters the
`--params` phase found first and then the usual suspects (`id`, `page`, `file`, `path`,
`url`, `redirect`, ...).

| Check | How it decides | What a finding shows |
| --- | --- | --- |
| SQL injection | adds `reconkit'`, `reconkit'-- -`, `reconkit"` and looks for a database error string (MySQL, PostgreSQL, MSSQL, SQLite, Oracle, ODBC) that is not in the baseline | the parameter, the payload, the error text |
| Reflected XSS | sends `"><rkx########>` and checks the angle-bracketed marker comes back in the body | the parameter, the payload, the reflected snippet |
| Local file inclusion | on file-like parameters (`file`, `path`, `page`, `doc`, `template`, `include`, `view`, ...) tries `../../../../etc/passwd`, `....//` and `/etc/passwd`, and confirms on `root:x:0:0` | the parameter, the payload, the passwd line |
| Flags | after a confirmed inclusion, also tries `/flag`, `/flag.txt`, `../../../../flag`, `../../../../flag.txt`, `flag.php` (source via `php://filter`) and prints whatever comes back verbatim | the flag string as read |
| Open redirect | sends `https://example.com/reconkit-redirect` on redirect-like parameters and reads the `Location` header without following it | the status and the Location it returned |
| Login form | detects a password input on the page | the form tag. No username or password is ever submitted |

The same limits as the other phases apply: 3 second timeout, capped workers, stop on
HTTP 429/503, and stop when a host answers 403 to the first few checks. A page that answers
403/429 is skipped rather than probed.

## CTF mode

`--ctf` is for a single target you are allowed to test, usually a challenge box: it turns
on `--dir-brute`, `--params`, `--exposed` and `--checks` together and then ranks everything
found by how likely it is to be the thing worth reading first.

```
python3 reconkit.py -d challenge.example --ctf --delay 0.3
```

The ranking puts exposed files and confirmed findings at the top, then parameters that
changed a response, then directories:

```
START HERE
------------------------------------------------------------
1. [flag] http://challenge.example/view?file=/etc/passwd
   flag{local_test_flag_1234}
2. [lfi] http://challenge.example/view?file=/etc/passwd&page
   root:x:0:0:root:/root:/bin/sh daemon:x:1:1:daemon:/usr/sbin:/bin/sh
3. [sqli] http://challenge.example/item?id=1
   <html><body>You have an error in your SQL syntax near 'reconkit''</body></html>
4. [xss] http://challenge.example/item?id=1
   <html><body>You have an error in your SQL syntax near '"><rkxxtjnzfsd>'</body></html>
5. [open-redirect] http://challenge.example/go?redirect=https://example.com&url
   302 Location: https://example.com
6. [login-form] http://challenge.example/login
   <form method="post" action="/login">
```

The same list leads the HTML and markdown reports and sits under `ranked` in the JSON.
The individual flags still work on their own and `--ctf` does not change what any of them
do. `--delay` is there for the same reason: on a real host, or one behind a WAF, a request
every fraction of a second is the difference between a scan and a block.

Before the parameters and the checks run, the tool reads the front page and follows the
links it finds on the same host, so endpoints like `/search?q=` or `/item?id=` are checked
instead of only the root URL. It stays on the host it started from, keeps at most 12 pages,
and keeps the query strings it finds.

## Historical URLs and JavaScript

**`--wayback`** asks the Wayback CDX API for the domain's historical URLs (no key needed),
drops the obvious assets (images, fonts, css, pdf, zip, source maps), removes duplicates,
keeps 25 and feeds them into the parameter and check phases. The summary gets a WAYBACK
section listing each URL with the parameters seen in it, and the JSON gets the same rows:

```
[6/10] wayback ...... 296 historical url(s), 25 kept, 21 added to the probe list
```

**`--js`** reads the same-host `.js` files the pages reference (up to 12), pulls out
endpoint-looking strings (`/api/v1/users`, `/graphql`, `/admin/...`, absolute URLs) and
flags strings that look like secrets: AWS access keys, Google API keys, Stripe live and
test keys, JWTs, and generic `key/secret/token/password = "..."` assignments. Each hit
gives the file and a short context line, and the value itself is always masked:

```
JAVASCRIPT (1 file(s) read)
endpoint   /api/v1/users
secret?    aws-access-key AKIA********OP  in http://demo.testfire.net/app.js
```

Endpoints found this way are added to the parameter and check targets.

## Scanning while signed in

`-H/--header` (repeatable) and `--cookie` add headers to every request in every phase, so
the tool can look at pages behind a login:

```
python3 reconkit.py -d app.example.com --checks --params --cookie 'session=...' -H 'Authorization: Bearer ...'
```

Header and cookie values are never printed in the summary, the report or the JSON, and the
GitHub Actions summary shows only whether they were set.

## Report files

Every run writes two files next to where you ran it, unless `--no-report` is passed:

```
reconkit-report-appsec-lab.vercel.app-20261206-0432.html
reconkit-report-appsec-lab.vercel.app-20261206-0432.md
```

The HTML file is self-contained (inline CSS, no external assets) and holds the target, the
date, the hosts with their technology, open ports, directories, parameters, exposed files
and nuclei findings. The markdown file has the same content as tables. In GitHub Actions
both are attached to the run as the `reconkit-report` artifact, and the run summary prints
the file name.

## JSON output

`-o scan.json` writes the same data for other tools:

```json
{
  "target": "appsec-lab.vercel.app",
  "tool": {"name": "reconkit", "version": "1.9"},
  "scanned_at": "2026-12-06T02:11:42Z",
  "ports_tested": [80, 443],
  "scope": {"file": "scope.txt", "rules": ["example.com - this exact host only"],
            "in_scope": ["example.com"], "out_of_scope": []},
  "hosts": [
    {
      "name": "appsec-lab.vercel.app",
      "ip": "64.29.17.3",
      "status": 200,
      "scheme": "https",
      "server": "Vercel",
      "title": "Home - AppSec Lab",
      "final_url": "https://appsec-lab.vercel.app/",
      "error": "",
      "tech": ["Vercel"],
      "ports": [80, 443]
    }
  ],
  "dirs": [{"host": "appsec-lab.vercel.app", "path": "/lab", "status": 200, "size": 1450, "redirect": ""}],
  "params": [{"url": "https://appsec-lab.vercel.app/lab/ssrf", "param": "url",
              "baseline": "200 1200B", "with_param": "200 1400B", "changed": "body"}],
  "exposed": [{"host": "appsec-lab.vercel.app", "path": "/.env", "status": 200, "size": 33, "check": "env"}],
  "ranked": [{"kind": "flag", "weight": 0, "label": "...", "detail": "..."}],
  "report": {"html": "reconkit-report-appsec-lab.vercel.app-20261206-0432.html",
             "markdown": "reconkit-report-appsec-lab.vercel.app-20261206-0432.md"},
  "nuclei": {
    "ran": true,
    "installed": true,
    "version": "v3.11.1",
    "findings": [
      {
        "template": "vercel-hosting-detect",
        "name": "Vercel Hosting Detected",
        "severity": "info",
        "matched_at": "https://appsec-lab.vercel.app/",
        "type": "http"
      }
    ]
  }
}
```

## Notes and limits

- crt.sh is a free public service and is sometimes slow or returns a 502. The tool retries,
  then falls back to Cert Spotter and then AlienVault OTX, both free and keyless, and reports
  what each source gave rather than failing the run. On a domain with wildcard DNS the
  fallbacks are what keep the host list from collapsing to the base domain, because the
  brute-force pass is skipped there.
- The wordlist pass resolves 25 common names. It is a sanity check, not a substitute for a
  real wordlist.
- Port scanning is a plain TCP connect on the ports you name. Keep the list short and stay
  inside scope.
- Subfinder, gau, katana and gf are optional. Each is used only when asked for
  (`--sources ...,subfinder`, `--gau`, `--katana`, `--gf`) and each reports `not installed`
  and steps aside rather than failing the scan when the binary is missing.
- Technology detection is heuristic and passive. It never sends an extra request to confirm
  a marker, so treat a hit as a strong hint rather than a fact.
- Nuclei is optional and only runs with `--nuclei`. Its default templates are not intrusive,
  but read a finding before you trust it: templates can match a banner or a guess.

## Licence

MIT. See [LICENSE](LICENSE).

## Authorisation

Only point this at systems you own or have written permission to test: your own lab, a CTF
challenge, a bug bounty program's in-scope hosts, or a client engagement. Scanning systems
without permission is illegal in most places and is not what this tool is for. The scan
phases are GET only, nothing is written, uploaded, executed or submitted, no credentials
are tried, and every phase stops on 403/429/503 or throttling.

See [SECURITY.md](SECURITY.md) for how to report a problem in the tool itself.

## Roadmap

- [ ] a `--resume` file so a long scan can be continued
- [ ] a proper subdomain takeover check (dangling CNAMEs) - detection only
- [ ] SARIF output for code scanning dashboards
- [ ] a small `reconkit diff` that compares two JSON results
- [ ] more checks, still GET only: SSRF-prone parameters, host-header reflection
- [ ] `--scope` entries taken straight from a program's API instead of a hand-kept file

## Contributing

Issues and pull requests are welcome - see [CONTRIBUTING.md](CONTRIBUTING.md). Run
`ruff check .` and `pytest -q` before opening one; CI runs both on 3.9 and 3.12.

## Licence

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Mohamed Samy.
