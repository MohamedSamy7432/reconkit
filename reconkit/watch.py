"""reconkit.watch - remember a domain's last result and report only what is new.

The baseline is a small JSON file per domain: hosts, open ports, found paths and
finding keys. A later run with --watch compares against it, puts the changes at
the top of the report, and writes the new baseline back.
"""
import json
import os

BASELINE_DIR = "baseline"


def default_path(domain):
    """Where the baseline for a domain lives unless --baseline says otherwise."""
    name = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in (domain or "target"))
    return os.path.join(BASELINE_DIR, f"{name}.json")


def load(path):
    """Read a baseline; a missing or broken file just means "first run"."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save(path, snapshot):
    """Write the baseline, creating its folder if needed."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(snapshot, handle, indent=2, sort_keys=True)


def finding_key(row):
    """One stable string per finding, so the same finding is not reported twice."""
    if "cname" in row:
        return f"takeover:{row.get('host')}:{row.get('service')}"
    if "type" in row:
        return f"check:{row.get('type')}:{row.get('url')}:{row.get('param', '')}"
    if "check" in row:
        return f"exposed:{row.get('host')}{row.get('path')}"
    return f"other:{sorted(row.items())}"


def snapshot(payload):
    """The small part of a result worth remembering between runs."""
    hosts = payload.get("hosts") or []
    findings = []
    for key in ("takeover", "checks", "exposed"):
        for row in payload.get(key) or []:
            findings.append(finding_key(row))
    return {
        "target": payload.get("target", ""),
        "scanned_at": payload.get("scanned_at", ""),
        "hosts": sorted(host["name"] for host in hosts),
        "ports": {host["name"]: sorted(host.get("ports") or []) for host in hosts},
        "dirs": sorted(f"{row['host']}{row['path']}" for row in payload.get("dirs") or []),
        "findings": sorted(set(findings)),
    }


def compare(before, now):
    """What is new in `now` compared with the `before` baseline."""
    if not before:
        return {}
    old_hosts = set(before.get("hosts") or [])
    new_hosts = set(now.get("hosts") or [])
    new_ports = []
    for host, ports in (now.get("ports") or {}).items():
        earlier = set((before.get("ports") or {}).get(host) or [])
        for port in ports:
            if port not in earlier:
                new_ports.append(f"{host}:{port}")
    changes = {
        "since": before.get("scanned_at", ""),
        "new_hosts": sorted(new_hosts - old_hosts),
        "gone_hosts": sorted(old_hosts - new_hosts),
        "new_ports": sorted(new_ports),
        "new_paths": sorted(set(now.get("dirs") or []) - set(before.get("dirs") or [])),
        "new_findings": sorted(set(now.get("findings") or []) - set(before.get("findings") or [])),
    }
    changes["total"] = sum(len(changes[key]) for key in
                           ("new_hosts", "new_ports", "new_paths", "new_findings"))
    return changes
