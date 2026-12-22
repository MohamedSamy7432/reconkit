"""reconkit.diff - compare two saved results and print only the difference.

`--watch` answers "what changed" while a scan is running: it keeps a small
baseline per domain and reads it back on the next run. This command answers the
same question from two results you already saved with `-o`, and because it reads
the whole result it can also say what disappeared and what changed in place.

    python reconkit.py diff old.json new.json

Nothing is scanned and nothing is written unless `-o` is given. A row is matched
across the two files by a stable key - a host by its name, a path by host and
path, a finding by type, url and parameter - so a host that moved from 200 to 403
is one changed row, not a deletion plus an addition.
"""
import argparse
import json
import sys

from .report import _target
from .util import log

HOST_FIELDS = ("status", "scheme", "server", "title", "final_url", "ip", "tech", "error")
PATH_FIELDS = ("status", "size", "redirect")
PARAM_FIELDS = ("baseline", "with_param", "changed")
EXPOSED_FIELDS = ("status", "size", "check")
FINDING_FIELDS = ("payload", "evidence")
TAKEOVER_FIELDS = ("cname", "service", "signature")
NUCLEI_FIELDS = ("severity", "name")

# the field names that do not read as plain English in "field before -> after"
FIELD_LABELS = {"with_param": "with parameter", "changed": "what changed",
                "final_url": "final url"}


def _text(value):
    """A value as one line of output; empty and missing read as '-'."""
    if value is None or value == "" or value == []:
        return "-"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value) or "-"
    return str(value)


def _short(value, width=60):
    text = _text(value)
    return text if len(text) <= width else text[: width - 3] + "..."


def _host_key(row):
    return str(row.get("name") or "")


def _path_key(row):
    return f"{row.get('host') or ''}{row.get('path') or ''}"


def _param_key(row):
    return f"{row.get('url') or ''}?{row.get('param') or ''}"


def _finding_key(row):
    return f"{row.get('type') or ''}:{row.get('url') or ''}:{row.get('param') or ''}"


def _takeover_key(row):
    return str(row.get("host") or "")


def _nuclei_key(row):
    return f"{row.get('template') or ''}:{row.get('matched_at') or ''}"


def _finding_label(row):
    return f"[{row.get('type') or 'finding'}] {_target(row)}"


# section in the diff, noun in the output, rows from a payload, key, fields compared in
# place, and the label the row is printed under (report._target is the url?param the
# summary and the report already print)
SPECS = (
    ("hosts", "host", lambda p: p.get("hosts") or [], _host_key, HOST_FIELDS,
     lambda row: _text(row.get("name"))),
    ("paths", "path", lambda p: p.get("dirs") or [], _path_key, PATH_FIELDS,
     _path_key),
    ("parameters", "parameter", lambda p: p.get("params") or [], _param_key, PARAM_FIELDS,
     _target),
    ("exposed", "exposed file", lambda p: p.get("exposed") or [], _path_key, EXPOSED_FIELDS,
     _path_key),
    ("findings", "finding", lambda p: p.get("checks") or [], _finding_key, FINDING_FIELDS,
     _finding_label),
    ("takeover", "takeover", lambda p: p.get("takeover") or [], _takeover_key,
     TAKEOVER_FIELDS,
     lambda row: f"{row.get('host') or ''} -> {row.get('cname') or '-'}"),
    ("nuclei", "nuclei finding", lambda p: (p.get("nuclei") or {}).get("findings") or [],
     _nuclei_key, NUCLEI_FIELDS,
     lambda row: f"{row.get('template') or ''} {row.get('matched_at') or ''}".strip()),
)


def _about(payload, path):
    """Which file this is, and when it was scanned."""
    tool = payload.get("tool") or {}
    return {
        "file": path,
        "target": payload.get("target") or "",
        "scanned_at": payload.get("scanned_at") or "",
        "version": tool.get("version") or "",
    }


def _index(rows, key):
    """Rows by their stable key; a key a file repeats keeps the first row."""
    out = {}
    for row in rows or []:
        if isinstance(row, dict):
            out.setdefault(key(row), row)
    return out


def _fields_changed(old, new, fields):
    """The fields whose value differs, with both values, in the order they are listed."""
    changes = []
    for name in fields:
        before, after = old.get(name), new.get(name)
        if before != after:
            changes.append({"field": name, "before": before, "after": after})
    return changes


def _empty(name, noun):
    return {"name": name, "noun": noun, "new": [], "gone": [], "changed": []}


def _section(name, noun, rows, key, fields, label, before, after):
    old = _index(rows(before), key)
    new = _index(rows(after), key)
    section = _empty(name, noun)
    for item in sorted(set(new) - set(old)):
        section["new"].append({"key": item, "label": label(new[item]), "row": new[item]})
    for item in sorted(set(old) - set(new)):
        section["gone"].append({"key": item, "label": label(old[item]), "row": old[item]})
    for item in sorted(set(old) & set(new)):
        changed = _fields_changed(old[item], new[item], fields)
        if changed:
            section["changed"].append({"key": item, "label": label(new[item]),
                                       "fields": changed})
    return section


def _ports(payload):
    rows = []
    for host in payload.get("hosts") or []:
        for port in host.get("ports") or []:
            rows.append({"host": host.get("name") or "", "port": port})
    return rows


def _port_section(before, after):
    """Open ports that appeared or closed on a host both files know about.

    A host that is new or gone already has its own line, so repeating every port
    it carried would say the same thing twice.
    """
    both = ({host.get("name") for host in before.get("hosts") or []}
            & {host.get("name") for host in after.get("hosts") or []})
    old = {(row["host"], row["port"]): row for row in _ports(before) if row["host"] in both}
    new = {(row["host"], row["port"]): row for row in _ports(after) if row["host"] in both}
    section = _empty("ports", "open port")
    for item in sorted(set(new) - set(old)):
        label = f"{item[0]}:{item[1]}"
        section["new"].append({"key": label, "label": label, "row": new[item]})
    for item in sorted(set(old) - set(new)):
        label = f"{item[0]}:{item[1]}"
        section["gone"].append({"key": label, "label": label, "row": old[item]})
    return section


def _strings_section(name, noun, old_rows, new_rows):
    old = {str(item) for item in old_rows or []}
    new = {str(item) for item in new_rows or []}
    section = _empty(name, noun)
    for item in sorted(new - old):
        section["new"].append({"key": item, "label": item, "row": item})
    for item in sorted(old - new):
        section["gone"].append({"key": item, "label": item, "row": item})
    return section


def _secret_key(row):
    return f"{row.get('kind') or ''}:{row.get('masked') or ''}:{row.get('file') or ''}"


def _js_sections(before, after):
    """JavaScript endpoints and secrets, only when both files read JavaScript."""
    old, new = before.get("js"), after.get("js")
    if not isinstance(old, dict) or not isinstance(new, dict):
        return []
    return [
        _strings_section("js-endpoints", "js endpoint",
                         old.get("endpoints"), new.get("endpoints")),
        _section("js-secrets", "js secret", lambda p: (p.get("js") or {}).get("secrets") or [],
                 _secret_key, ("kind", "masked", "file"),
                 lambda row: f"{row.get('kind') or 'secret'} {row.get('masked') or ''} "
                             f"in {row.get('file') or '-'}",
                 before, after),
    ]


def compare(before, after):
    """What is new, what is gone and what changed between two results."""
    sections = [_section(name, noun, rows, key, fields, label, before, after)
                for name, noun, rows, key, fields, label in SPECS]
    sections.insert(1, _port_section(before, after))
    sections.extend(_js_sections(before, after))
    counts = {"new": 0, "gone": 0, "changed": 0}
    for section in sections:
        for kind in counts:
            counts[kind] += len(section[kind])
    counts["total"] = counts["new"] + counts["gone"] + counts["changed"]
    return {"sections": sections, "counts": counts}


def render(result):
    """The console output, one block each for what is new, gone and changed."""
    before, after = result["before"], result["after"]
    title = after["target"] or before["target"] or "two results"
    lines = [
        f"reconkit diff - {title}",
        f"before: {before['file']}, scanned {before['scanned_at'] or 'unknown'}",
        f"after:  {after['file']}, scanned {after['scanned_at'] or 'unknown'}",
    ]
    for kind, heading, verb in (("new", "NEW", "new"), ("gone", "GONE", "gone"),
                                ("changed", "CHANGED", "changed")):
        rows = [(section["noun"], entry) for section in result["sections"]
                for entry in section[kind]]
        if not rows:
            continue
        lines += ["", heading, "-" * max(len(heading), 20)]
        for noun, entry in rows:
            label = _short(entry["label"], 110)
            if kind != "changed":
                lines.append(f"{verb} {noun}: {label}")
                continue
            detail = ", ".join(f"{FIELD_LABELS.get(field['field'], field['field'])} "
                               f"{_short(field['before'])} -> {_short(field['after'])}"
                               for field in entry["fields"])
            lines.append(f"changed {noun} {label}: {detail}")
    counts = result["counts"]
    if not counts["total"]:
        lines += ["", "no change between the two files"]
    lines += ["", f"summary: {counts['new']} new, {counts['gone']} gone, "
                  f"{counts['changed']} changed"]
    return lines


def load_result(path):
    """Read a result written by -o. Only JSON is accepted, and it has to be one of ours."""
    with open(path, encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path}: the result must be a JSON object")
    if not any(key in data for key in ("target", "hosts", "scanned_at")):
        raise ValueError(f"{path}: not a reconkit result (no target, hosts or scanned_at)")
    return data


def build_parser():
    parser = argparse.ArgumentParser(
        prog="reconkit diff",
        description="Compare two results saved with -o and print what is new, what is gone "
                    "and what changed between them. Nothing is scanned and nothing is "
                    "written unless -o is given.",
    )
    parser.add_argument("before", metavar="BEFORE.json", help="the earlier result")
    parser.add_argument("after", metavar="AFTER.json", help="the later result")
    parser.add_argument("-o", "--json-out", metavar="FILE",
                        help="also write the difference to this JSON file")
    return parser


def main(argv=None):
    """Print the difference. 0 compared, 1 a file could not be read."""
    args = build_parser().parse_args(argv)
    try:
        before = load_result(args.before)
        after = load_result(args.after)
    except (OSError, ValueError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    old_target = before.get("target") or ""
    new_target = after.get("target") or ""
    if old_target and new_target and old_target != new_target:
        print(f"[!] warning: {args.before} is for {old_target} and {args.after} is for "
              f"{new_target} - the difference mixes two targets", file=sys.stderr)
    result = {"before": _about(before, args.before), "after": _about(after, args.after)}
    result.update(compare(before, after))
    for line in render(result):
        print(line)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
        log("out", f"json written to {args.json_out}")
    return 0
