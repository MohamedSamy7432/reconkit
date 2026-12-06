"""reconkit.nuclei - part of the reconkit package."""
import json
import re


def nuclei_version(binary):
    import subprocess

    try:
        out = subprocess.run([binary, "-version"], capture_output=True, text=True, timeout=30)
    except Exception:
        return ""
    text = (out.stdout or "") + (out.stderr or "")
    match = re.search(r"Nuclei Engine Version:\s*(\S+)", text)
    return match.group(1) if match else ""

def run_nuclei(urls, limit_seconds):
    """Run nuclei with its default templates against the live URLs.

    Returns (findings, note, version). A missing binary is not an error: the
    rest of the scan has already finished and the note says how to install it.
    """
    import shutil
    import subprocess

    binary = shutil.which("nuclei")
    if not binary:
        return [], ("not installed - skipping "
                    "(install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)"), ""
    version = nuclei_version(binary)
    if not urls:
        return [], "no live host to scan", version

    cmd = [binary, "-jsonl", "-silent", "-no-color", "-duc", "-retries", "1", "-timeout", "5"]
    for url in urls:
        cmd += ["-u", url]
    findings = []
    note = f"scanning {len(urls)} url(s)"
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        out, _ = proc.communicate(timeout=limit_seconds)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        note = f"stopped after {limit_seconds:.0f}s"
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        info = row.get("info") or {}
        findings.append({
            "template": row.get("template-id", ""),
            "name": info.get("name", ""),
            "severity": (info.get("severity") or "").lower(),
            "matched_at": row.get("matched-at") or row.get("host", ""),
            "type": row.get("type", ""),
        })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order.get(f["severity"], 5), f["template"]))
    if not note.startswith("stopped"):
        note = f"{len(findings)} finding(s)"
    return findings, note, version
