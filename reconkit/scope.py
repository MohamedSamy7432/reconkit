"""reconkit.scope - decide whether a host is inside the program's scope.

A scope file is a list of entries, one per line, and a line may hold several
entries separated by commas. `#` starts a comment, blank lines are ignored:

    example.com                 the exact host only - not its subdomains
    *.example.com               any subdomain of example.com, apex not included
    https://api.example.com/v1  a full URL - its host is what counts
    example.com:8443            a host with a port - the port is ignored
    203.0.113.10                an IP address, exact
    *                           everything (a program that really is that open)

The rule is deliberately strict: a host is in scope only when an entry covers
it, and a bare domain is not a wildcard. Listing example.com does not allow
www.example.com, because that is the reading most bug bounty programs use and
the one that keeps a scan from wandering out of bounds.

A scope file does two jobs. It is the allow list the guard checks, and it is also a list
of targets: an entry that names one host - a bare host, a host with a port, an IP or a
full URL - is a host to scan in its own right. A program can list staging hosts on a
different registrable domain from the one a scan started at, and enumerating that domain
would never turn them up, so the entry has to bring them in. A wildcard or `*` names no
single host and stays a filter.
"""
import urllib.parse

KIND_MEANING = {
    "any": "every host",
    "wildcard": "any subdomain, the apex itself is not included",
    "host": "this exact host only",
    "url": "this exact host, taken from the URL",
}


def normalise_host(name):
    """Lower-case a host, drop a trailing dot, a port and any scheme."""
    text = (name or "").strip().lower()
    if "://" in text:
        text = urllib.parse.urlsplit(text).hostname or ""
    text = text.rstrip(".")
    if text.startswith("["):                 # [2001:db8::1]:8443
        return text[1:].split("]", 1)[0]
    if text.count(":") == 1:                 # host:port
        head, _, tail = text.partition(":")
        if tail.isdigit():
            return head
    return text


def parse_entry(raw):
    """Turn one scope line into a rule, or None when the line says nothing."""
    text = raw.split("#", 1)[0].strip()
    if not text:
        return None
    kind = "host"
    if "://" in text:
        host = urllib.parse.urlsplit(text).hostname or ""
        kind = "url"
    else:
        head = text.split("/", 1)[0]         # example.com/* and example.com/path
        if head == "*":
            return {"raw": text, "kind": "any", "host": "*"}
        if head.startswith("*."):
            kind = "wildcard"
            head = head[2:]
        host = normalise_host(head)
    if not host:
        raise ValueError(f"scope entry has no host: {text!r}")
    return {"raw": text, "kind": kind, "host": host}


def load_scope(path):
    """Read a scope file into a list of rules. Raises on a line without a host."""
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    rules = []
    for number, line in enumerate(lines, 1):
        line = line.split("#", 1)[0]        # a comma inside a comment names no host
        for piece in line.split(","):
            try:
                rule = parse_entry(piece)
            except ValueError as exc:
                raise ValueError(f"{path}:{number}: {exc}") from None
            if rule:
                rules.append(rule)
    if not rules:
        raise ValueError(f"{path}: no scope entries - refusing to treat every host as out of scope")
    return rules


def describe(rule):
    """One line saying what a rule allows, for the summary and the report."""
    meaning = KIND_MEANING.get(rule["kind"], "exact host only")
    if rule["kind"] == "wildcard":
        return f"*.{rule['host']} - {meaning}"
    return f"{rule['raw']} - {meaning}"


def match(rules, host):
    """Is this host inside the scope? Returns (allowed, the reason)."""
    name = normalise_host(host)
    for rule in rules:
        if rule["kind"] == "any":
            return True, "every host (*)"
        if rule["kind"] == "wildcard":
            if name != rule["host"] and name.endswith("." + rule["host"]):
                return True, f"*.{rule['host']} (wildcard)"
        elif name == rule["host"]:
            label = "full URL entry" if rule["kind"] == "url" else "exact host"
            return True, f"{rule['raw']} ({label})"
    return False, "no scope entry covers this host"


def filter_hosts(names, rules):
    """Split a host list into the ones to scan and the ones never to touch."""
    inside, outside = [], []
    for name in names:
        allowed, reason = match(rules, name)
        if allowed:
            inside.append(name)
        else:
            outside.append({"host": name, "reason": reason})
    return inside, outside


def scan_targets(rules):
    """The hosts the scope file names outright: each one is a target, not only a rule.

    A wildcard or `*` covers many hosts but names none of them, so it stays a filter. A
    bare host, a host with a port, an IP or a full URL names exactly one host, and a
    program that lists it means "test this one" - even when it sits on another
    registrable domain and enumeration never finds it.
    """
    hosts = []
    for rule in rules:
        if rule["kind"] in ("host", "url") and rule["host"] not in hosts:
            hosts.append(rule["host"])
    return hosts
