# reconkit

A small command-line recon tool for the first pass of a web assessment: it takes one
domain, finds its subdomains, works out which hosts are alive, and reports what each one
serves and which TCP ports answer, in one summary.

Written for authorised testing only. Run it against domains you own or have written
permission to test.

## What it does

1. **Subdomain enumeration** from certificate transparency logs (crt.sh), with an optional
   DNS wordlist pass and optional [subfinder](https://github.com/projectdiscovery/subfinder)
   when the binary is installed. Wildcard DNS is detected first, so a wildcard does not
   fill the results with made-up hostnames.
2. **Resolution** of every name, in parallel.
3. **HTTP probe** over HTTPS, falling back to HTTP, recording status code, `Server` header
   and page title.
4. **Technology fingerprint** per live host, read from what the server already sends back:
   the `Server` header, `X-Powered-By`, CDN and hosting headers, session cookie names and
   page markers.
5. **TCP port scan** of the ports you name, defaulting to 80 and 443.
6. **Optional nuclei run** over the live hosts, with its findings folded into the same
   output and JSON.

Everything is Python standard library: no dependencies, no API keys, nothing to install
beyond Python 3.9+.

## Install

```bash
git clone https://github.com/MohamedSamy7432/reconkit.git
cd reconkit
python3 reconkit.py --help
```

## Usage

```
reconkit.py -d example.com [options]

  -d, --domain          domain to start from, e.g. example.com
  -f, --hosts-file      file with one host per line; skips enumeration
  --sources             comma list: crt, brute, subfinder, hackertarget (default: crt,brute)
  -p, --ports           comma list of TCP ports to test (default: 80,443); "" to skip
  -t, --threads         worker threads (default: 20)
  --timeout             per-request timeout in seconds (default: 5)
  --limit               max hosts to probe (default: 200)
  --enum-only           list subdomains and stop, no probing or scanning
  --dir-brute           request common paths on each live host (bundled list)
  --dir-wordlist        file of paths to use instead of the bundled list
  --params              probe common parameter names on live pages
  --exposed             check well-known sensitive files (.git/HEAD, .env, backups)
  --checks              verify common web issues (read-only, GET only)
  --ctf                 CTF mode: everything above that helps on a single target, ranked
  --delay               seconds to wait before each request (default: 0)
  --wayback             pull historical URLs from the Wayback CDX API and probe them
  --js                  read the site's own JavaScript for endpoints and likely secrets
  -H, --header          extra request header, repeatable, e.g. -H 'Authorization: Bearer ...'
  --cookie              cookie header to send with every request
  --no-report           skip the HTML and markdown report (written by default)
  --nuclei              also run nuclei against the live hosts (default templates)
  --nuclei-timeout      overall limit for the nuclei run in seconds (default: 300)
  -o, --json-out        write the full result to this JSON file
  -q, --quiet           only print the summary
```

## Run it in the cloud (GitHub Actions)

No local machine needed. Open the repository's **Actions** tab, pick **recon scan** in the
left column, press **Run workflow**, type a domain and start it. The scan runs on a
GitHub-hosted runner and prints to the run log; the same output is copied to the run
summary, and the JSON result is attached to the run as the `reconkit-json` artefact.

The workflow is [`.github/workflows/recon.yml`](.github/workflows/recon.yml). Its inputs:

| Input | Required | Default | Meaning |
| --- | --- | --- | --- |
| `domain` | yes | `appsec-lab.vercel.app` | Domain to scan |
| `ports` | no | `80,443` | Ports to test; leave empty to skip the port scan |
| `enum_only` | no | `false` | Only enumerate subdomains, skip probing |
| `dir_brute` | no | `false` | Also brute-force common paths (bundled list) |
| `params` | no | `false` | Also probe common parameter names |
| `exposed` | no | `false` | Also check well-known sensitive files |
| `checks` | no | `false` | Also verify common web issues (read-only) |
| `nuclei` | no | `false` | Also run nuclei (the runner installs it and its templates first) |
| `ctf` | no | `false` | CTF mode: dir brute, params, exposed files and the checks in one go, ranked |
| `wayback` | no | `false` | Also pull historical URLs from the Wayback CDX API and probe them |
| `js` | no | `false` | Also read the site's own JavaScript for endpoints and likely secrets |
| `header` | no | empty | Extra request header, e.g. `Authorization: Bearer ...` (never printed) |
| `cookie` | no | empty | Cookie header sent with every request (never printed) |
| `delay` | no | `0` | Seconds to wait before each request; `0.5` or `1` keeps the scan gentle |

A real run from a GitHub runner (6 December 2026):

```
[1/4] crt.sh ....... unavailable
[1/4] wildcard DNS . yes (*.appsec-lab.vercel.app -> 216.198.79.67), brute skipped
[1/4] total ........ 1 host(s) (base domain included)
[2/4] resolving 1 host(s)
[3/4] probing http and https
[4/4] scanning 2 port(s): 80,443

reconkit - appsec-lab.vercel.app - 1 host(s) - 18.7s

HOST                   STATUS  SCHEME  SERVER        TITLE
-----------------------------------------------------------------------------------
appsec-lab.vercel.app     200  https   Vercel        Home - AppSec Lab

HOST                   OPEN TCP PORTS
-----------------------------------------
appsec-lab.vercel.app  80, 443

summary: 1/1 alive, 2 open port(s)
[out] json written to scan.json
```

crt.sh rate-limits some shared runner addresses; when that happens the run says so and
continues with the base domain plus whatever the wordlist finds.

## Example run

Against the author's own app, `appsec-lab.vercel.app` (2026-12-06):

```console
$ python3 reconkit.py -d appsec-lab.vercel.app -o scan.json
[1/4] crt.sh ....... unavailable
[1/4] wildcard DNS . yes (*.appsec-lab.vercel.app -> 64.29.17.3), brute skipped
[1/4] total ........ 1 host(s) (base domain included)
[2/4] resolving 1 host(s)
[3/4] probing http and https
[4/4] scanning 2 port(s): 80,443

reconkit - appsec-lab.vercel.app - 1 host(s) - 6.5s

HOST                   STATUS  SCHEME  SERVER        TECH                          TITLE
-----------------------------------------------------------------------------------------------------------------
appsec-lab.vercel.app     200  https   Vercel        Vercel                        Home - AppSec Lab

HOST                   OPEN TCP PORTS
-----------------------------------------
appsec-lab.vercel.app  80, 443

summary: 1/1 alive, 2 open port(s)

TECH STACK
-----------------------------------------------------------------------------------
appsec-lab.vercel.app  Vercel
[out] json written to scan4.json
```

Two things that run shows, and why they are reported instead of hidden: the host is on a
Vercel wildcard certificate, so certificate transparency has no subdomains to give, and the
domain answers for *any* label, so the wordlist pass is skipped rather than reporting a
hundred identical wildcard hits.

Enumeration on its own, passive, no probing:

```console
$ python3 reconkit.py -d example.com --enum-only
[1/4] crt.sh ....... 7 names
[1/4] total ........ 7 host(s) (base domain included)
dev.example.com
emudhra-lab.example.com
example.com
m.example.com
products.example.com
support.example.com
www.example.com
```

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
  "tool": {"name": "reconkit", "version": "1.1"},
  "scanned_at": "2026-12-06T02:11:42Z",
  "ports_tested": [80, 443],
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

- crt.sh is a free public service and is sometimes slow or returns a 502. The tool retries
  and reports `unavailable` rather than failing the run.
- The wordlist pass resolves 25 common names. It is a sanity check, not a substitute for a
  real wordlist.
- Port scanning is a plain TCP connect on the ports you name. Keep the list short and stay
  inside scope.
- Subfinder is optional. Install it and add `--sources crt,subfinder` to use it; the tool
  never calls it without being asked.
- Technology detection is heuristic and passive. It never sends an extra request to confirm
  a marker, so treat a hit as a strong hint rather than a fact.
- Nuclei is optional and only runs with `--nuclei`. Its default templates are not intrusive,
  but read a finding before you trust it: templates can match a banner or a guess.

## Licence

MIT. See [LICENSE](LICENSE).
