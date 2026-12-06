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
4. **TCP port scan** of the ports you name, defaulting to 80 and 443.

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
$ python3 reconkit.py -d appsec-lab.vercel.app
[1/4] crt.sh ....... 0 names
[1/4] wildcard DNS . yes (*.appsec-lab.vercel.app -> 216.198.79.3), brute skipped
[1/4] total ........ 1 host(s) (base domain included)
[2/4] resolving 1 host(s)
[3/4] probing http and https
[4/4] scanning 2 port(s): 80,443

reconkit - appsec-lab.vercel.app - 1 host(s) - 19.6s

HOST                   STATUS  SCHEME  SERVER        TITLE
-----------------------------------------------------------------------------------
appsec-lab.vercel.app     200  https   Vercel        Home - AppSec Lab

HOST                   OPEN TCP PORTS
-----------------------------------------
appsec-lab.vercel.app  80, 443

summary: 1/1 alive, 2 open port(s)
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

## JSON output

`-o scan.json` writes the same data for other tools:

```json
{
  "target": "appsec-lab.vercel.app",
  "scanned_at": "2026-12-06T01:49:11Z",
  "ports_tested": [80, 443],
  "hosts": [
    {
      "name": "appsec-lab.vercel.app",
      "ip": "216.198.79.131",
      "status": 200,
      "scheme": "https",
      "server": "Vercel",
      "title": "Home - AppSec Lab",
      "final_url": "https://appsec-lab.vercel.app/",
      "error": "",
      "ports": [80, 443]
    }
  ]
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

## Licence

MIT. See [LICENSE](LICENSE).
