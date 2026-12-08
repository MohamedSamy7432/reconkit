"""reconkit.analyze - turn a finished scan into a ranked shortlist of places to look."""
import os
import re
import time
import urllib.parse

from .util import human_size

TOP_OVERALL = 10        # leads repeated at the top of the file, across every host
MAX_LEADS = 150         # leads the shortlist keeps in total
MAX_PER_HOST = 25       # leads kept for a single host
TEXT_LIMIT = 100        # how much of a url the one-line summaries keep

# kind -> (base score, what to try first). A higher score means look here sooner.
KINDS = {
    "verified": (100, "a finding the scan verified - confirm it by hand, then write it up"),
    "takeover": (95, "the service answers as unclaimed - check whether the name can be registered"),
    "exposed-file": (90, "read it: a served .git or .env is usually a straight path to secrets"),
    "secret": (80, "check the key is live before reporting it"),
    "nuclei": (75, "confirm the template hit by hand before reporting it"),
    "admin": (55, "request it with no session, then with a low-privilege one"),
    "api": (50, "try the neighbouring version, and the same path without a token"),
    "upload": (45, "try a file type the form does not expect, and a filename with ../ in it"),
    "auth": (42, "test password reset, username enumeration and a missing rate limit"),
    "redirect": (38, "put an outside host in the redirect value and see where it lands"),
    "parameter": (34, "change the value: an id you do not own, a quote, ../, or an outside URL"),
    "status": (22, "the status is the interesting part: 401/403 means the path is there, guarded"),
    "path": (14, "a path that answered - open it and see what is behind it"),
}

ORDER = tuple(KINDS)    # the order kinds are listed in the summary table

VERIFIED_BONUS = {"flag": 15, "lfi": 12, "sqli": 12, "xss": 8, "open-redirect": 5, "login-form": 2}

SEVERITY_BONUS = {"critical": 12, "high": 9, "medium": 5, "low": 2}

ADMIN_WORDS = {"admin", "administrator", "manage", "manager", "management", "console",
               "dashboard", "internal", "debug", "actuator", "phpmyadmin", "setup", "install",
               "config", "private", "staging", "server-status"}

ADMIN_MARKS = ("/admin", "/.git", "/.svn", "/.env", "/actuator", "/phpmyadmin",
               "/server-status", "/wp-admin", "/console", "/internal", "/debug")

API_WORDS = {"api", "apis", "rest", "graphql", "gql", "rpc", "json", "xmlrpc", "swagger",
             "openapi", "docs"}

AUTH_WORDS = {"login", "signin", "signup", "register", "oauth", "oauth2", "token", "tokens",
              "session", "password", "passwd", "reset", "forgot", "sso", "saml", "auth",
              "authenticate", "authorize", "mfa", "2fa", "verify", "account", "profile"}

# Paths that spell the words out with an underscore or a hyphen, so _words() splits them
# into pieces that match nothing: /users/sign_up is a signup page, not a plain path.
AUTH_MARKS = ("sign_up", "sign-up", "signin", "sign_in", "sign-in", "log_in", "log-in",
              "users/sign")

UPLOAD_WORDS = {"upload", "uploads", "import", "export", "attachment", "attachments", "media",
                "backup", "dump", "download", "downloads", "file", "files"}

REDIRECT_PARAMS = {"redirect", "redirect_uri", "redirect_url", "url", "uri", "next", "return",
                   "returnurl", "return_url", "continue", "dest", "destination", "target",
                   "goto", "callback", "r", "u"}

GUARDED = (401, 403, 405, 429)

REDIRECT_STATUS = (301, 302, 303, 307, 308)

SIGN_IN_WORDS = {"login", "logon", "signin", "sso", "saml", "oauth", "oauth2", "authorize",
                "session", "sessions", "devise"}

SIGN_IN_MARKS = ("sign_in", "sign-in", "log_in", "log-in", "sessions/new", "session/new")

CATCH_ALL_MIN = 3       # paths answering alike before they count as one page

DEMOTABLE = ("admin", "api", "upload", "auth", "redirect", "parameter", "path", "status")


def _host(url):
    return urllib.parse.urlsplit(url).netloc

def _path(url):
    return urllib.parse.urlsplit(url).path or "/"

def _query(url):
    return set(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, keep_blank_values=True))

def _with_param(url, param):
    """url?param as a person would type it, without doubling an existing query."""
    if not param:
        return url
    parts = urllib.parse.urlsplit(url)
    if param in urllib.parse.parse_qs(parts.query, keep_blank_values=True):
        return url
    return f"{url}{'&' if parts.query else '?'}{param}"

def _short(text, limit=TEXT_LIMIT):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."

def _clean(text, limit=140):
    """Evidence as one readable line: no tags, no runs of whitespace."""
    text = re.sub(r"<[^>]*>", " ", str(text or ""))
    return _short(text, limit)

def _words(path):
    return {word for word in re.split(r"[^a-z0-9]+", path.lower()) if word}

def _version_mark(path):
    return re.search(r"(^|/)v\d+(/|$)", path.lower()) is not None

def _sign_in_target(target):
    """Does this redirect target look like the site's own sign-in page?"""
    text = str(target or "").strip().lower()
    if not text:
        return False
    path = urllib.parse.urlsplit(text).path if "://" in text else text.split("?", 1)[0]
    if _words(path) & SIGN_IN_WORDS:
        return True
    return any(mark in path for mark in SIGN_IN_MARKS)

def _sign_in_redirect(status, redirect):
    """A path that answers 3xx towards the sign-in page is behind authentication."""
    return status in REDIRECT_STATUS and _sign_in_target(redirect)

def _kind_for(path, params, status, redirect):
    """Say what one endpoint looks like, strongest hint first, and why."""
    words = _words(path)
    low = path.lower()
    reasons = []
    kind = ""
    signin = _sign_in_redirect(status, redirect)
    if low.startswith("/.well-known/"):
        kind = "path"
        reasons.append("a discovery document the site publishes on purpose - rarely a bug, "
                       "sometimes a list of endpoints")
    elif signin:
        kind = "auth"
        reasons.append(f"answers a redirect to the sign-in page ({_short(redirect, 70)}): the "
                       "path is real and sits behind authentication")
    elif words & ADMIN_WORDS or any(mark in low for mark in ADMIN_MARKS):
        kind = "admin"
        reasons.append("path looks administrative or internal")
    elif words & API_WORDS or _version_mark(path):
        kind = "api"
        reasons.append("path looks like an API")
    elif words & UPLOAD_WORDS:
        kind = "upload"
        reasons.append("path looks like an upload, import or export")
    elif words & AUTH_WORDS or any(mark in low for mark in AUTH_MARKS):
        kind = "auth"
        reasons.append("path looks like a sign-in, session or account endpoint")
    redirectish = params & REDIRECT_PARAMS
    if redirectish and kind in ("", "parameter", "path", "status"):
        kind = "redirect"
        reasons.append("carries a redirect-style parameter (" + ", ".join(sorted(redirectish)) + ")")
    if redirect and not signin:
        reasons.append(f"answers a redirect to {_short(redirect, 70)}")
        if kind in ("", "parameter", "path", "status"):
            kind = "redirect"
    if params:
        names = sorted(params)
        reasons.append("takes " + (", ".join(names) if len(names) <= 4
                                   else ", ".join(names[:4]) + ", ..."))
    if status in (401, 403):
        reasons.append(f"HTTP {status}: the path exists and is guarded")
    elif status == 500:
        reasons.append("HTTP 500: the path exists and the server failed on it")
    elif status in (405, 429):
        reasons.append(f"HTTP {status}: it is there but does not like this request")
    elif status == 200:
        reasons.append("HTTP 200")
    if not kind:
        if params:
            kind = "parameter"
        elif status in GUARDED or status == 500:
            kind = "status"
        else:
            kind = "path"
    return kind, reasons

def _score(kind, params, status, redirect, sources):
    """One number for how much manual-testing value an endpoint seems to carry."""
    score = KINDS.get(kind, KINDS["path"])[0]
    if params:
        score += 8 + 4 * min(len(params) - 1, 3)
    if status in (401, 403):
        score += 9
    elif status == 500:
        score += 7
    elif status == 200:
        score += 4
    elif status in (405, 429):
        score += 3
    if redirect:
        score += 3
    if sources & {"wayback", "gau"}:
        score -= 6                  # a historical url may be long dead
    if sources & {"params", "checks", "dirs"}:
        score += 3                  # the scan watched it answer in this run
    return max(1, score)

def build_shortlist(payload):
    """Group what the scan collected by host, drop the duplicates and rank the leads."""
    rows = {}

    def add(host, path, url="", status=0, redirect="", params=(), source="", why=(),
            kind="", bonus=0, label="", size=0):
        if not host:
            return
        path = path or "/"
        row = rows.setdefault((host, path), {
            "host": host, "path": path, "url": "", "status": 0, "redirect": "",
            "params": set(), "sources": set(), "why": [], "kind": "", "bonus": 0, "label": "",
            "size": 0,
        })
        if url and not row["url"]:
            row["url"] = url
        if status and not row["status"]:
            row["status"] = status
        if size and not row["size"]:
            row["size"] = size
        if redirect and not row["redirect"]:
            row["redirect"] = redirect
        if kind and not row["kind"]:
            row["kind"] = kind
        if label and not row["label"]:
            row["label"] = label
        row["bonus"] = max(row["bonus"], bonus)
        row["params"].update(name for name in params if name)
        if source:
            row["sources"].add(source)
        for reason in why:
            if reason and reason not in row["why"]:
                row["why"].append(reason)

    for row in payload.get("checks") or []:
        url = row.get("url") or ""
        param = row.get("param") or ""
        add(_host(url), _path(url), url=_with_param(url, param), params=(param,), source="checks",
            kind="verified", bonus=VERIFIED_BONUS.get(row.get("type"), 0),
            label=_with_param(url, param),
            why=[f"verified {row.get('type')}: "
                 f"{_clean(row.get('evidence')) or 'the check confirmed it'}"])

    for row in payload.get("takeover") or []:
        add(row.get("host") or "", "/", source="takeover", kind="takeover",
            why=[f"CNAME {row.get('cname')} at {row.get('service')}: {row.get('signature')}"])

    for row in payload.get("exposed") or []:
        add(row.get("host") or "", row.get("path") or "/", status=row.get("status") or 0,
            source="exposed", kind="exposed-file",
            why=[f"served publicly ({row.get('check')}), confirmed by content"])

    js = payload.get("js") or {}
    for secret in js.get("secrets") or []:
        file_url = secret.get("file") or ""
        add(_host(file_url), _path(file_url) or "/", url=file_url, source="js", kind="secret",
            label=f"{secret.get('kind')} {secret.get('masked')} in {file_url}",
            why=[f"{secret.get('kind')} in {file_url}: {_clean(secret.get('context'), 100)}"])

    for finding in (payload.get("nuclei") or {}).get("findings") or []:
        url = finding.get("matched_at") or ""
        add(_host(url), _path(url), url=url, source="nuclei", kind="nuclei",
            bonus=SEVERITY_BONUS.get((finding.get("severity") or "").lower(), 0),
            why=[f"{finding.get('severity') or 'unknown'}: {finding.get('template')} - "
                 f"{finding.get('name')}"])

    for row in payload.get("dirs") or []:
        add(row.get("host") or "", row.get("path") or "/", status=row.get("status") or 0,
            redirect=row.get("redirect") or "", source="dirs", size=row.get("size") or 0)

    for row in payload.get("params") or []:
        url = row.get("url") or ""
        add(_host(url), _path(url), url=url, params=(row.get("param") or "",), source="params",
            why=[f"?{row.get('param')} changes the response "
                 f"({row.get('baseline')} -> {row.get('with_param')})"])

    for key in ("wayback", "gau"):
        for row in payload.get(key) or []:
            url = row.get("url") or ""
            bonus = -12 if _path(url).lower().startswith("/.well-known/") else 0
            add(_host(url), _path(url), url=url, source=key, bonus=bonus,
                params=_query(url) | set(row.get("params") or ()))

    for url in payload.get("katana") or []:
        add(_host(url), _path(url), url=url, source="katana", params=_query(url))

    for url in payload.get("gf") or []:
        add(_host(url), _path(url), url=url, source="gf", params=_query(url),
            why=["matched one of the gf patterns (ssrf, redirect, sqli, xss, lfi, rce, idor, "
                 "debug_logic)"])

    base = ""
    for file_url in js.get("files") or []:
        parts = urllib.parse.urlsplit(file_url)
        if parts.netloc:
            base = f"{parts.scheme or 'https'}://{parts.netloc}"
            break
    for endpoint in js.get("endpoints") or []:
        if "://" in endpoint:
            url = endpoint
        elif base and endpoint.startswith("/"):
            url = base + endpoint
        else:
            continue
        add(_host(url), _path(url), url=url, source="js", params=_query(url),
            why=["named in the site's own JavaScript"])

    allowed = set()
    alive = 0
    for host in payload.get("hosts") or []:
        name = host.get("name") if isinstance(host, dict) else getattr(host, "name", "")
        status = host.get("status") if isinstance(host, dict) else getattr(host, "status", 0)
        scheme = (host.get("scheme") if isinstance(host, dict)
                  else getattr(host, "scheme", "")) or "https"
        if not name:
            continue
        allowed.add(name)
        if status:
            alive += 1
        if status in GUARDED or status == 500:
            add(name, "/", url=f"{scheme}://{name}/", status=status, source="probe",
                why=["the front page answers with a guarded or broken status"])

    leads = []
    for row in rows.values():
        if allowed and row["host"] not in allowed:
            continue        # the scope guard decides what may be touched; this keeps it that way
        params = set(row["params"])
        if row["path"] == "/" and not params and not row["status"]:
            continue        # a bare historical front page says nothing the probe did not
        detected, reasons = _kind_for(row["path"], params, row["status"], row["redirect"])
        kind = row["kind"] or detected
        url = row["url"] or f"https://{row['host']}{row['path']}"
        leads.append({
            "kind": kind,
            "host": row["host"],
            "path": row["path"],
            "url": url,
            "label": row["label"] or url,
            "status": row["status"],
            "size": row["size"],
            "params": sorted(params),
            "score": _score(kind, params, row["status"], row["redirect"], row["sources"])
                     + row["bonus"],
            "why": reasons + row["why"],
            "try": KINDS.get(kind, KINDS["path"])[1],
            "sources": sorted(row["sources"]),
        })

    leads = _collapse_catch_all(leads)
    leads.sort(key=lambda lead: (-lead["score"], lead["host"], lead["path"]))
    counts = {}
    for lead in leads:
        counts[lead["kind"]] = counts.get(lead["kind"], 0) + 1

    groups, kept = {}, []
    for lead in leads:
        group = groups.setdefault(lead["host"], {"host": lead["host"], "count": 0,
                                                 "shown": 0, "best": 0, "leads": []})
        group["count"] += 1
        group["best"] = max(group["best"], lead["score"])
        if group["shown"] >= MAX_PER_HOST or len(kept) >= MAX_LEADS:
            continue
        group["shown"] += 1
        group["leads"].append(lead)
        kept.append(lead)
    ordered = sorted(groups.values(), key=lambda g: (-g["best"], -g["count"], g["host"]))

    return {
        "target": payload.get("target") or "",
        "tool_version": (payload.get("tool") or {}).get("version") or "",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scanned_at": payload.get("scanned_at") or "",
        "total": len(leads),
        "shown": len(kept),
        "counts": counts,
        "hosts": ordered,
        "leads": kept,
        "scanned": {
            "hosts": len(allowed),
            "alive": alive,
            "dirs": len(payload.get("dirs") or []),
            "params": len(payload.get("params") or []),
            "exposed": len(payload.get("exposed") or []),
            "checks": len(payload.get("checks") or []),
        },
    }

def _collapse_catch_all(leads):
    """One page answering under many paths is one lead, not twenty-seven.

    A server that sends the same status and the same body size for path after path is
    telling you it answers everything alike: a soft 404, a Spring error page, a CMS
    catch-all, or an edge that guards every path with the same 401. The status does not
    have to be 200 - the identical 401 or the identical login page is exactly the same
    problem - so the paths are grouped by host, status and size whatever the status is.
    Each group becomes a single lead that says how many others answered the same way.
    """
    buckets = {}
    for lead in leads:
        if lead["size"]:
            buckets.setdefault((lead["host"], lead["status"], lead["size"]), []).append(lead)
    dropped = set()
    for (_, status, size), group in buckets.items():
        if len(group) < CATCH_ALL_MIN:
            continue
        # the shortest path is the plainest name for the page the whole group serves
        group.sort(key=lambda lead: (-lead["score"], len(lead["path"]), lead["path"]))
        keep = group[0]
        others = len(group) - 1
        keep["score"] = max(1, keep["score"] - 10)
        keep["catch_all"] = others
        if status in GUARDED and keep["kind"] in DEMOTABLE:
            keep["kind"] = "status"
            keep["score"] = min(keep["score"], KINDS["status"][0])
            keep["try"] = KINDS["status"][1]
            keep["why"].insert(0,
                f"{others} other path(s) on this host answered the same HTTP {status} and the "
                f"same {human_size(size)} - the host guards every path alike, so the status "
                "says nothing about this path")
        else:
            keep["why"].append(
                f"{others} other path(s) on this host answered the same HTTP {status} and the "
                f"same {human_size(size)} - the server probably answers every path alike, so "
                "open one and move on")
        for lead in group[1:]:
            dropped.add(id(lead))
    return [lead for lead in leads if id(lead) not in dropped]

def _lead_lines(lead, index):
    bits = []
    if lead["status"]:
        bits.append(f"HTTP {lead['status']}")
    if lead["params"]:
        bits.append("params: " + ", ".join(lead["params"]))
    head = (f"{index}. **[{lead['kind']}]** {_short(lead['label'])} - "
            f"{', '.join(bits) or 'no status recorded'} - score {lead['score']}")
    why = "; ".join(lead["why"][:3]) or "collected by the scan"
    return [head, f"   - why: {why}", f"   - try: {lead['try']}"]

def markdown_lines(shortlist):
    """The shortlist as markdown, one string per line."""
    scanned = shortlist.get("scanned") or {}
    lines = [f"# reconkit analysis - {shortlist.get('target') or 'scan'}", "",
             f"Built {shortlist.get('generated_at') or ''} from the scan of "
             f"{shortlist.get('scanned_at') or 'this run'} "
             f"(reconkit {shortlist.get('tool_version') or 'unknown'}).", "",
             f"{scanned.get('alive', 0)} live host(s), {scanned.get('dirs', 0)} path(s), "
             f"{scanned.get('params', 0)} parameter(s), {scanned.get('exposed', 0)} exposed "
             f"file(s) and {scanned.get('checks', 0)} verified finding(s) went in.", "",
             "This is a shortlist, not a verdict. It only re-reads what the scan already "
             "collected, so it sends no extra requests and lists nothing outside the scan's "
             "scope. The `why` line is what the scan saw; `try` is what to test first.", ""]
    counts = shortlist.get("counts") or {}
    if counts:
        lines += ["## At a glance", "", "| Kind | Leads |", "| --- | --- |"]
        for kind in ORDER:
            if counts.get(kind):
                lines.append(f"| {kind} | {counts[kind]} |")
        lines += ["", f"{shortlist.get('shown', 0)} of {shortlist.get('total', 0)} lead(s) are "
                      "listed below; the rest scored too low to be worth the space.", ""]
    leads = shortlist.get("leads") or []
    if not leads:
        lines += ["## Nothing stood out", "",
                  "The scan finished but nothing it collected looks like a place to start: no "
                  "endpoint took a parameter, no path looked administrative, like an API or like "
                  "an upload, and no response was out of the ordinary. Run more phases "
                  "(`--dir-brute`, `--params`, `--wayback`, `--js`, `--checks`) or widen the "
                  "scope, then look again.", ""]
        return lines
    lines += ["## Start here", ""]
    for index, lead in enumerate(leads[:TOP_OVERALL], 1):
        lines += _lead_lines(lead, index)
    lines.append("")
    for group in shortlist.get("hosts") or []:
        note = f"{group['shown']} lead(s), best score {group['best']}"
        if group["count"] > group["shown"]:
            note += f" - {group['count'] - group['shown']} lower-scoring one(s) left out"
        lines += [f"## {group['host']}", "", f"_{note}_", ""]
        for index, lead in enumerate(group["leads"], 1):
            lines += _lead_lines(lead, index)
        lines.append("")
    lines += ["---", "",
              "Generated by reconkit. Only what the server answered is listed; nothing here is "
              "inferred. Use it only on systems you own or are authorised to test.", ""]
    return lines

def summary_lines(shortlist, limit=8):
    """The compact version printed after the scan and put in the run summary."""
    leads = shortlist.get("leads") or []
    if not leads:
        return ["nothing stood out - the scan collected nothing that looks like a place to start"]
    lines = []
    for index, lead in enumerate(leads[:limit], 1):
        extra = f"  params: {', '.join(lead['params'])}" if lead["params"] else ""
        lines.append(f"{index}. [{lead['kind']}] {_short(lead['host'] + lead['path'])}"
                     f"  ({lead['score']}){extra}")
        lines.append(f"   {lead['why'][0] if lead['why'] else ''}")
    if shortlist.get("total", 0) > min(limit, len(leads)):
        lines.append(f"... and {shortlist['total'] - min(limit, len(leads))} more in the file")
    return lines

def write_analysis(shortlist, out_dir="."):
    """Write the shortlist as markdown next to the scan's own report. Returns the path."""
    stamp = time.strftime("%Y%m%d-%H%M")
    name = re.sub(r"[^A-Za-z0-9.-]+", "_", shortlist.get("target") or "scan")
    path = os.path.join(out_dir, f"reconkit-analysis-{name}-{stamp}.md")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(markdown_lines(shortlist)).rstrip() + "\n")
    return path
