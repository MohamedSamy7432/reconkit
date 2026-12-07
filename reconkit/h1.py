"""reconkit.h1 - turn a confirmed finding into a HackerOne submission draft.

Nothing here finds a bug. It takes a finding you already confirmed by hand and
writes it in the shape a HackerOne report needs, so the draft is complete before
you open the submission form:

    title, severity, affected asset, summary, steps to reproduce,
    proof of concept (request and response), impact, remediation, references

The input is a small JSON file, or the same values as flags:

    {
      "title": "Reflected XSS on the search page",
      "severity": "high",
      "asset": "https://shop.example.com/search",
      "weakness": "CWE-79 Cross-site Scripting (XSS) - Reflected",
      "summary": "The q parameter is echoed into the page unencoded.",
      "steps": ["Open https://shop.example.com/search?q=test", "..."],
      "poc": {"request": "GET /search?q=... HTTP/1.1", "response": "HTTP/1.1 200 OK ..."},
      "impact": "An attacker can run script in a victim's session.",
      "remediation": "Encode the parameter on output.",
      "references": ["https://owasp.org/www-community/attacks/xss/"]
    }

A draft is only written when the sections a reviewer would look for are there.
An empty or half-filled submission is refused rather than written.
"""
import argparse
import json
import re
import sys

from .util import log

SEVERITIES = ("none", "low", "medium", "high", "critical")

REQUIRED = (
    ("title", "title"),
    ("severity", "severity"),
    ("asset", "affected asset"),
    ("summary", "summary"),
    ("steps", "steps to reproduce"),
    ("poc", "proof of concept"),
    ("impact", "impact"),
)

OPTIONAL = ("weakness", "remediation", "references")


def _blank(value):
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, tuple, dict)):
        return not any(not _blank(item) for item in value)
    return False


def load_finding(path):
    """Read a finding file. Only JSON is accepted, and it has to be an object."""
    with open(path, encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path}: the finding must be a JSON object")
    return data


def validate(finding):
    """Everything wrong with this finding, as a list of sentences."""
    problems = []
    for key, label in REQUIRED:
        if _blank(finding.get(key)):
            problems.append(f"missing {label} ({key})")
    severity = str(finding.get("severity") or "").strip().lower()
    if severity and severity not in SEVERITIES:
        problems.append(f"severity must be one of {', '.join(SEVERITIES)} (got {severity!r})")
    poc = finding.get("poc")
    if isinstance(poc, dict):
        for half in ("request", "response"):
            if _blank(poc.get(half)):
                problems.append(f"proof of concept is missing its {half}")
    steps = finding.get("steps")
    if isinstance(steps, (list, tuple)) and steps and all(_blank(step) for step in steps):
        problems.append("steps to reproduce is a list of empty steps")
    return problems


def _steps(value):
    if isinstance(value, (list, tuple)):
        rows = [str(step).strip() for step in value if not _blank(step)]
    else:
        rows = [line.strip() for line in str(value).splitlines() if line.strip()]
    return "\n".join(f"{number}. {row}" for number, row in enumerate(rows, 1))


def _references(value):
    if isinstance(value, (list, tuple)):
        rows = [str(item).strip() for item in value if not _blank(item)]
    else:
        rows = [line.strip() for line in str(value).splitlines() if line.strip()]
    return "\n".join(f"- {row}" for row in rows)


def _poc(value):
    """The request and the response as two labelled code blocks."""
    if isinstance(value, dict):
        parts = []
        for label, key in (("Request", "request"), ("Response", "response")):
            text = str(value.get(key) or "").strip()
            if text:
                parts.append(f"**{label}**\n\n```http\n{text}\n```")
        return "\n\n".join(parts)
    return f"```\n{str(value).strip()}\n```"


def render(finding):
    """The markdown draft, in the order a HackerOne reviewer reads it."""
    title = str(finding["title"]).strip()
    severity = str(finding["severity"]).strip().lower()
    asset = str(finding["asset"]).strip()
    weakness = str(finding.get("weakness") or "").strip()
    lines = [f"# {title}", ""]
    lines.append(f"**Severity:** {severity.capitalize()}")
    if weakness:
        lines.append(f"**Weakness:** {weakness}")
    lines.append(f"**Affected asset:** {asset}")
    lines += ["", "## Summary", "", str(finding["summary"]).strip(),
              "", "## Steps to reproduce", "", _steps(finding["steps"]),
              "", "## Proof of concept", "", _poc(finding["poc"]),
              "", "## Impact", "", str(finding["impact"]).strip()]
    remediation = str(finding.get("remediation") or "").strip()
    lines += ["", "## Remediation", "", remediation or "Not provided."]
    references = finding.get("references")
    lines += ["", "## References", "", _references(references) if not _blank(references)
              else "Not provided.", ""]
    return "\n".join(lines)


def default_path(finding):
    """hackerone-<slug>.md next to where the command was run."""
    slug = re.sub(r"[^a-z0-9]+", "-", str(finding.get("title") or "finding").lower()).strip("-")
    return f"hackerone-{slug[:60] or 'finding'}.md"


def _overlay(finding, args):
    """Flags win over the file, so a single field can be fixed without an edit."""
    for key in ("title", "severity", "asset", "weakness", "summary", "steps", "poc",
                "impact", "remediation"):
        value = getattr(args, key, None)
        if value not in (None, [], ""):
            finding[key] = value
    if getattr(args, "reference", None):
        finding["references"] = args.reference
    return finding


def build_parser():
    parser = argparse.ArgumentParser(
        prog="reconkit h1",
        description="Write a HackerOne submission draft from a finding you already confirmed. "
                    "Input is a small JSON file, flags, or both (flags win).",
    )
    parser.add_argument("--finding", metavar="FILE",
                        help="JSON file with the finding: title, severity, asset, summary, steps, "
                             "poc, impact, and optionally weakness, remediation, references")
    parser.add_argument("--title", help="report title")
    parser.add_argument("--severity", help="one of: " + ", ".join(SEVERITIES))
    parser.add_argument("--asset", help="affected asset, e.g. https://app.example.com/search")
    parser.add_argument("--weakness", help="weakness or CWE, e.g. 'CWE-79 Cross-site Scripting'")
    parser.add_argument("--summary", help="what the issue is, in a few sentences")
    parser.add_argument("--steps", action="append", metavar="STEP",
                        help="one step to reproduce; repeat for each step")
    parser.add_argument("--poc", help="proof of concept: the request and the response")
    parser.add_argument("--impact", help="what an attacker gets out of it")
    parser.add_argument("--remediation", help="how to fix it")
    parser.add_argument("--reference", action="append", metavar="URL",
                        help="a reference; repeat for each one")
    parser.add_argument("--out", metavar="FILE",
                        help="where to write the draft (default: hackerone-<title>.md)")
    return parser


def main(argv=None):
    """Write the draft, or refuse and say what is missing. 0 written, 1 refused."""
    args = build_parser().parse_args(argv)
    finding = {}
    if args.finding:
        try:
            finding = load_finding(args.finding)
        except (OSError, ValueError) as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 1
    finding = _overlay(finding, args)
    problems = validate(finding)
    if problems:
        print("[!] refusing to write a draft - the submission would be incomplete:", file=sys.stderr)
        for problem in problems:
            print(f"    - {problem}", file=sys.stderr)
        return 1
    path = args.out or default_path(finding)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(render(finding))
    log("out", f"hackerone draft written to {path} - read it before you submit")
    return 0
