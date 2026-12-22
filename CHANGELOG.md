# Changelog

All notable changes to reconkit. The tool follows a simple version scheme: a minor
number for each feature set, a patch number for fixes.

## 2.2 - 2026-12-22

- `reconkit diff old.json new.json`: compare two results saved with `-o` and print what is
  new, what is gone and what changed between them, so a repeat scan of the same program
  shows only the difference. `--watch` already answers that question for a scan that is
  running, from a small baseline it keeps itself; this reads the full result instead, so it
  can also say what disappeared and what changed in place, not only what appeared. Rows are
  matched by a stable key - a host by its name, a path by host and path, a finding by type,
  url and parameter - so a host that moved from 200 to 403 is one changed row rather than a
  deletion plus an addition. Hosts, open ports, paths, parameters, exposed files, checks,
  takeovers, nuclei findings and the JavaScript endpoints and secrets are compared. Ports
  are compared only on hosts both files know, because a host that is new or gone already has
  its own line, and JavaScript only when both files read it. Nothing is scanned and nothing
  is written unless `-o` is given, which writes the same difference as JSON. A file that is
  not a reconkit result is refused with exit 1, and two files for different targets are
  compared with a warning on stderr instead of being refused.
- Tests: the new, gone and changed rows of every section, a host that changed in place
  instead of being reported twice, a port that opened on a host both files know against the
  ports of a new host, the empty difference, the three console blocks and the summary line,
  `-o`, the refusal of a missing, broken and unrelated file, the two-target warning, and a
  real scan compared with its own JSON.

## 2.1 - 2026-12-08

Two defects a real run on a bug bounty target exposed.

- A scope entry is now also a scan target. Before, the scope file only filtered the hosts
  enumeration turned up from the domain you typed, so a program that lists its staging
  hosts on another registrable domain (`staging-app.bany.dev` and `staging-api.bany.dev`
  while the run started at `ynab.com`) had those hosts listed as in scope and never
  scanned. An entry that names one host - a bare host, a host with a port, an IP or a full
  URL - is now added to the host list, ahead of the enumerated ones so `--limit` cannot
  drop it. A wildcard or `*` names no single host and stays a filter, and `--hosts-file`
  still scans exactly the list you wrote. The console says how many hosts came from the
  file and how many from enumeration, and the report lists the ones the file named. The
  guard's promise is unchanged: nothing outside the scope list is ever contacted, and a
  test asserts that a host nothing covers is still neither resolved nor probed.
- The analysis no longer scores noise as leads. Identical answers are collapsed whatever
  the status is, not only on 200: on that target every path on `staging-api.bany.dev`
  returned the same 68-byte 401 and every `/admin.*` variant on the app returned the same
  38.2 kB login page, and 671 collected paths became 656 leads of which about four were
  real. Those groups now collapse into one lead each, and a group of identical guarded
  answers (401/403/405/429) becomes a `status` lead that says the host guards every path
  alike. A path that answers a redirect to the site's sign-in page is an `auth` lead
  instead of an `admin` one. `/users/sign_up`-style paths spelled with an underscore are
  read as auth pages rather than plain paths.
- A comma inside a comment line in a scope file no longer parses as a host: comments are
  stripped before a line is split on commas, so a comment can never become a scan target.
- Tests: the named-host target (added, not duplicated, never outside the scope), the
  report section for named hosts, the collapse on a non-200 status, the guarded group
  demotion, the sign-in redirect as an auth lead, and that rows without a body size are
  never collapsed.

## 2.0 - 2026-12-08

- A ranked shortlist. Every run now also writes
  `reconkit-analysis-<target>-<stamp>.md` next to the report: the scan's own findings grouped
  by host, deduplicated across sources (the same endpoint seen by the directory scan, the
  parameter scan and Wayback is one lead) and ranked by how much manual testing they are
  worth. A lead is one of thirteen kinds - verified finding, takeover, exposed file, secret,
  nuclei hit, admin path, API path, upload, auth, redirect, parameter, interesting status,
  plain path - and each one carries a `why` (what the scan saw) and a `try` (what to test
  first). The score adds the kind's weight to what sharpens an endpoint: more parameters, a
  401/403, a 500, an answer the scan watched happen. Historical-only URLs score lower, and
  `/.well-known` documents are pushed to the bottom.
- A server that answers the same HTTP 200 and the same body size for path after path (a soft
  404, a Spring error page, a CMS catch-all) no longer fills the shortlist: those paths are
  collapsed into one lead that says how many others answered the same way, and scores lower.
  Found on the first real run, where `/admin/1`, `/admin/backup`, `/admin/config` and 24 more
  were all the same 8.2 kB page.
- The file is laid out for reading: `## At a glance` counts by kind, `## Start here` for the
  ten best across hosts, then one section per host, best first. At most 25 leads per host and
  150 in the file. The console prints the top eight under `ANALYSIS` and the JSON result
  carries the whole shortlist under `analysis`. `--no-analysis` turns it off.
- The scope guard still owns what may be touched: the analysis only re-reads hosts the scan
  was allowed to contact, so a host that was blocked never appears in the shortlist. A test
  runs a scan with a blocked host and asserts the file never names it.
- The scan workflow gained two steps on the same output: the shortlist's first 120 lines go
  into the run summary and the whole file is attached as the `reconkit-analysis` artifact.
  No new inputs, no new dependencies, and the existing steps are unchanged.
- Tests: the kinds and the ranking, deduplication across three sources, the per-host cap, the
  empty scan, the markdown shape, the file write, and the CLI wiring end to end against the
  local fixture (with and without `--no-analysis`).

## 1.9 - 2026-12-07

- `--scope FILE`: a scope guard. The file lists what the program covers - bare domains,
  `*.wildcards`, full URLs and hosts with a port - and every host the run turns up is
  checked against it. Hosts an entry covers are enumerated, probed and scanned as usual;
  hosts nothing covers are not resolved, not probed, not port scanned and never sent a
  request. They are listed in the console under `SCOPE` and in both reports under
  "Out of scope - never contacted", each with the reason it was blocked, and the rules
  themselves are printed so a skipped host is never a mystery. A bare domain is exact:
  `example.com` does not allow `www.example.com`, while `*.example.com` allows the
  subdomains and not the apex. An empty scope file stops the run instead of treating
  every host as out of scope.
- `reconkit h1 --finding FILE` (or the same values as flags): writes a HackerOne
  submission draft in the shape the form asks for - title, severity, affected asset,
  weakness, summary, steps to reproduce, proof of concept as a request and a response,
  impact, remediation, references. It refuses to write anything when a section is
  missing, when severity is outside HackerOne's set, or when the proof of concept has no
  request or no response, and it says exactly what is missing. Flags override the file.
- A scope line may hold several entries separated by commas, and the scan workflow has a
  `scope` input (comma or newline separated, empty means no filtering) that writes the
  list to a file and passes `--scope` through. The run summary repeats the entries and
  lists every blocked host with its reason, so a scan started from the Actions tab is
  held to the same rule as a local one.
- Tests: the scope matcher (wildcard, bare domain, full URL, port, IP, case, comma
  separated line), the workflow wiring, a run
  where an out-of-scope host is never resolved or probed, the blocked host in both
  report formats, and the HackerOne draft (complete, refused, flags, broken file).
- `pyproject.toml` now carries the version the tool reports; it still said 1.7.0 while
  the package said 1.8.

## 1.8 - 2026-12-07

- Subdomain enumeration no longer dies when crt.sh is unavailable. `crt` now falls back to
  Cert Spotter (`api.certspotter.com`) and then AlienVault OTX passive DNS, both free and
  keyless, and stops at the first one that returns names. This matters most on a domain
  with wildcard DNS, where the brute-force pass is skipped and a crt.sh outage used to
  leave the base domain as the only host.
- `certspotter` and `otx` can also be named directly in `--sources`.
- Tests cover the fallback chain: crt.sh down, Cert Spotter down, and the case where crt.sh
  answers so the fallbacks are never called.
- Four optional external tools, each with its own workflow checkbox, off by default so a
  light run stays light, installed on demand in the workflow, and skipped cleanly when the
  install fails: `subfinder` (30+ passive sources feeding the host list, via
  `--sources ...,subfinder`), `gau` (`--gau`, historical URLs from Wayback and Common
  Crawl, added to the probe list the way `--wayback` is), `katana` (`--katana`, crawls the
  live hosts and adds what it finds) and `gf` (`--gf`, keeps only the collected URLs that
  match a pattern: ssrf, redirect, sqli, xss, lfi, rce, idor, debug_logic).
- Tests cover each of the three new wrappers: parsed output, a missing binary, and a
  failing binary.

## 1.7 - 2026-12-07

- `--depth N` (default `1`, max `3`): how many link hops to follow from the starting
  page(s) when looking for pages to test. Deeper pages now feed the parameter and check
  phases, which is what makes a category index page worth crawling from.
- `--seed-url URL` (repeatable or comma-separated): start the crawl from a page other
  than the front page, same host only.
- `--takeover`: CNAME fingerprints for GitHub Pages, Heroku, Amazon S3, Azure, Shopify,
  Netlify, Vercel, Fastly, WordPress, Tumblr, Pantheon, Zendesk, Unbounce, Surge,
  Bitbucket and Read the Docs, plus the body signature each serves for an unclaimed
  resource. A takeover is only reported when both line up.
- `--watch` and `--baseline`: a small JSON baseline per domain, a CHANGES section at the
  top of the next run (new host, new port, new path, new finding) and the full report
  kept as before.
- The scan workflow gains `depth`, `seed_url`, `takeover` and `watch` inputs, restores
  and saves the baseline with the Actions cache, and installs a pinned nuclei
  (`v3.11.1`) so the nuclei phase actually runs and says so in the run summary.
- `--ctf` turns the nuclei phase on, so the workflow now installs nuclei when `ctf` is
  ticked as well (it used to install only when `nuclei` itself was ticked), and the run
  summary prints the reconkit version that actually ran.
- The console names the phases that were left off (`takeover (--takeover)`,
  `watch (--watch)`) instead of staying silent, so a run with them disabled cannot be
  mistaken for an older build.

## 1.6 - 2026-12-06

- The tool is a package now (`reconkit/` with `cli`, `enum`, `probe`, `ports`, `tech`,
  `dirs`, `params`, `exposed`, `checks`, `wayback`, `js`, `report`, `http`, `util`,
  `nuclei`). `python reconkit.py` still works exactly as before.
- `pyproject.toml`: `pip install .` gives a `reconkit` console command. Runtime is the
  standard library only; `pytest` and `ruff` live in the `dev` extra.
- `--version`, `--verbose`, and clean exit codes.
- Unit tests (pytest) for the pure logic, with a local fixture server, and a CI workflow
  that runs `ruff` and `pytest` on push and pull requests.
- Repo documents: `CONTRIBUTING.md`, `SECURITY.md`, this changelog, MIT `LICENSE`.
- README rewritten with an options table, a real example run and an authorisation notice.

## 1.5 - 2026-12-06

- `--wayback`: historical URLs from the Wayback CDX API, deduped and fed into the
  parameter and check phases.
- `--js`: reads the site's own JavaScript for endpoints and likely secrets, with the
  value masked everywhere it is printed.
- `-H/--header` and `--cookie`: applied to every request in every phase.
- Link discovery before the parameter and check phases.
- Fix: the login-form finding quotes the form that holds the password field.

## 1.4 - 2026-12-06

- `--ctf`: one flag for a single target, with a ranked "start here" list at the top of
  the summary and the report.
- `--delay`: a wait before each request, for hosts behind a WAF.

## 1.3 - 2026-12-06

- `--checks`: read-only verification of SQL injection, reflected XSS, local file
  inclusion (plus flag files), open redirect and login forms.

## 1.2 - 2026-12-06

- `--dir-brute` with a bundled wordlist and `--dir-wordlist` to override it.
- `--params`: parameter names that change a response.
- `--exposed`: well-known sensitive files, confirmed by content.

## 1.1 - 2026-12-06

- Technology detection per host.
- Optional nuclei run behind `--nuclei`, which degrades cleanly when nuclei is missing.

## 1.0 - 2026-12-06

- First version: subdomain enumeration, alive probe, TCP port scan, titles, JSON output
  and a self-contained HTML report.
