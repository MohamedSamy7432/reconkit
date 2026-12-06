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
| `nuclei` | no | `false` | Also run nuclei (the runner installs it and its templates first) |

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
