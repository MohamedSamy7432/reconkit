"""The diff command: what is new, what is gone and what changed between two results."""
import json
import urllib.parse

from reconkit import diff
from reconkit.cli import main

BEFORE = {
    "target": "example.com",
    "tool": {"name": "reconkit", "version": "2.2"},
    "scanned_at": "2026-12-15T09:00:00Z",
    "hosts": [
        {"name": "example.com", "ip": "192.0.2.10", "status": 200, "scheme": "https",
         "server": "nginx", "title": "Home", "final_url": "https://example.com/",
         "error": "", "tech": ["nginx"], "ports": [80, 443]},
        {"name": "dev.example.com", "ip": "192.0.2.11", "status": 200, "scheme": "https",
         "server": "nginx", "title": "Dev", "final_url": "https://dev.example.com/",
         "error": "", "tech": [], "ports": [8080]},
    ],
    "dirs": [{"host": "example.com", "path": "/admin", "status": 200, "size": 1200,
              "redirect": ""},
             {"host": "example.com", "path": "/old", "status": 200, "size": 300,
              "redirect": ""}],
    "params": [{"url": "https://example.com/search", "param": "q", "baseline": "200 1200B",
                "with_param": "200 1210B", "changed": "body"}],
    "exposed": [],
    "checks": [{"type": "xss", "url": "https://example.com/search", "param": "q",
                "payload": "\"><rkx1>", "evidence": "the marker came back"}],
    "takeover": [],
    "nuclei": {"ran": True, "installed": True, "version": "v3.11.1", "findings": []},
}

AFTER = {
    "target": "example.com",
    "tool": {"name": "reconkit", "version": "2.2"},
    "scanned_at": "2026-12-19T09:00:00Z",
    "hosts": [
        {"name": "example.com", "ip": "192.0.2.10", "status": 403, "scheme": "https",
         "server": "nginx", "title": "Home", "final_url": "https://example.com/",
         "error": "", "tech": ["nginx", "Next.js"], "ports": [80, 443, 8443]},
        {"name": "api.example.com", "ip": "192.0.2.12", "status": 200, "scheme": "https",
         "server": "uvicorn", "title": "API", "final_url": "https://api.example.com/",
         "error": "", "tech": ["uvicorn"], "ports": [443]},
    ],
    "dirs": [{"host": "example.com", "path": "/admin", "status": 200, "size": 1500,
              "redirect": ""},
             {"host": "example.com", "path": "/backup.zip", "status": 200, "size": 900,
              "redirect": ""}],
    "params": [{"url": "https://example.com/search", "param": "q", "baseline": "200 1200B",
                "with_param": "403 900B", "changed": "status"},
               {"url": "https://example.com/item", "param": "id", "baseline": "200 800B",
                "with_param": "500 1400B", "changed": "status"}],
    "exposed": [{"host": "example.com", "path": "/.env", "status": 200, "size": 33,
                 "check": "env"}],
    "checks": [{"type": "xss", "url": "https://example.com/search", "param": "q",
                "payload": "\"><rkx1>", "evidence": "reflected twice"},
               {"type": "sqli", "url": "https://example.com/item", "param": "id",
                "payload": "reconkit'", "evidence": "You have an error in your SQL syntax"}],
    "takeover": [{"host": "old.example.com", "cname": "old.herokuapp.com",
                  "service": "heroku", "signature": "No such app"}],
    "nuclei": {"ran": True, "installed": True, "version": "v3.11.1",
               "findings": [{"template": "exposed-panel", "name": "Panel",
                             "severity": "low", "matched_at": "https://example.com/admin",
                             "type": "http"}]},
}


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def section(result, name):
    return next(item for item in result["sections"] if item["name"] == name)


def labels(entries):
    return [entry["label"] for entry in entries]


def test_a_new_host_and_a_host_that_disappeared_are_reported():
    result = diff.compare(BEFORE, AFTER)
    assert labels(section(result, "hosts")["new"]) == ["api.example.com"]
    assert labels(section(result, "hosts")["gone"]) == ["dev.example.com"]


def test_a_host_that_moved_status_is_one_changed_row_not_a_gone_and_a_new_one():
    result = diff.compare(BEFORE, AFTER)
    hosts = section(result, "hosts")
    assert "example.com" not in labels(hosts["new"]) + labels(hosts["gone"])
    changed = hosts["changed"][0]
    assert changed["label"] == "example.com"
    fields = {field["field"]: (field["before"], field["after"]) for field in changed["fields"]}
    assert fields["status"] == (200, 403)
    assert fields["tech"] == (["nginx"], ["nginx", "Next.js"])


def test_a_new_port_is_reported_only_on_a_host_both_files_know():
    result = diff.compare(BEFORE, AFTER)
    ports = section(result, "ports")
    assert labels(ports["new"]) == ["example.com:8443"]
    # dev.example.com is gone and api.example.com is new: their own lines say so
    assert labels(ports["gone"]) == []


def test_paths_parameters_findings_exposed_files_and_takeovers():
    result = diff.compare(BEFORE, AFTER)
    paths = section(result, "paths")
    assert labels(paths["new"]) == ["example.com/backup.zip"]
    assert labels(paths["gone"]) == ["example.com/old"]
    assert paths["changed"][0]["label"] == "example.com/admin"
    assert paths["changed"][0]["fields"] == [{"field": "size", "before": 1200, "after": 1500}]

    params = section(result, "parameters")
    assert labels(params["new"]) == ["https://example.com/item?id"]
    assert params["changed"][0]["label"] == "https://example.com/search?q"

    assert labels(section(result, "exposed")["new"]) == ["example.com/.env"]

    findings = section(result, "findings")
    assert labels(findings["new"]) == ["[sqli] https://example.com/item?id"]
    assert labels(findings["changed"]) == ["[xss] https://example.com/search?q"]

    takeover = section(result, "takeover")
    assert labels(takeover["new"]) == ["old.example.com -> old.herokuapp.com"]

    nuclei = section(result, "nuclei")
    assert labels(nuclei["new"]) == ["exposed-panel https://example.com/admin"]


def test_the_same_file_twice_has_no_difference():
    result = diff.compare(BEFORE, BEFORE)
    assert result["counts"] == {"new": 0, "gone": 0, "changed": 0, "total": 0}
    assert "no change between the two files" in diff.render(
        {"before": diff._about(BEFORE, "a.json"), "after": diff._about(BEFORE, "a.json"),
         **result})


def test_render_prints_the_three_blocks_and_a_summary():
    result = {"before": diff._about(BEFORE, "monday.json"),
              "after": diff._about(AFTER, "friday.json"), **diff.compare(BEFORE, AFTER)}
    text = "\n".join(diff.render(result))
    assert text.startswith("reconkit diff - example.com")
    assert "before: monday.json, scanned 2026-12-15T09:00:00Z" in text
    assert "NEW\n" in text and "GONE\n" in text and "CHANGED\n" in text
    assert "new host: api.example.com" in text
    assert "gone host: dev.example.com" in text
    assert "new open port: example.com:8443" in text
    assert "changed host example.com: status 200 -> 403" in text
    assert "summary: 8 new, 2 gone, 4 changed" in text


def test_the_command_prints_the_difference(tmp_path, capsys):
    old = write(tmp_path, "monday.json", BEFORE)
    new = write(tmp_path, "friday.json", AFTER)
    code = main(["diff", str(old), str(new)])
    out = capsys.readouterr().out
    assert code == 0
    assert "reconkit diff - example.com" in out
    assert "new host: api.example.com" in out
    assert "changed path example.com/admin: size 1200 -> 1500" in out


def test_json_out_holds_the_same_difference(tmp_path, capsys):
    old = write(tmp_path, "monday.json", BEFORE)
    new = write(tmp_path, "friday.json", AFTER)
    out_path = tmp_path / "diff.json"
    code = main(["diff", str(old), str(new), "-o", str(out_path)])
    capsys.readouterr()
    assert code == 0
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["before"]["file"] == str(old)
    assert payload["after"]["scanned_at"] == "2026-12-19T09:00:00Z"
    assert payload["counts"]["total"] == 14
    assert labels(section(payload, "hosts")["new"]) == ["api.example.com"]


def test_a_file_that_is_not_a_result_is_refused(tmp_path, capsys):
    old = write(tmp_path, "monday.json", BEFORE)
    missing = main(["diff", str(old), str(tmp_path / "nope.json")])
    assert missing == 1
    assert "nope.json" in capsys.readouterr().err

    other = tmp_path / "other.json"
    other.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    code = main(["diff", str(old), str(other)])
    assert code == 1
    assert "not a reconkit result" in capsys.readouterr().err

    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert main(["diff", str(broken), str(old)]) == 1
    assert "not valid JSON" in capsys.readouterr().err


def test_two_targets_are_compared_with_a_warning(tmp_path, capsys):
    old = write(tmp_path, "staging.json", {**BEFORE, "target": "staging.example.com"})
    new = write(tmp_path, "prod.json", {**BEFORE, "target": "example.com"})
    code = main(["diff", str(old), str(new)])
    captured = capsys.readouterr()
    assert code == 0
    assert "mixes two targets" in captured.err
    assert "reconkit diff - example.com" in captured.out


def test_javascript_endpoints_and_secrets_are_compared():
    old = {**BEFORE, "js": {"files": ["https://example.com/app.js"],
                            "endpoints": ["/api/v1/users"],
                            "secrets": [{"kind": "aws-access-key", "masked": "AKIA****OP",
                                         "file": "https://example.com/app.js"}]}}
    new = {**AFTER, "js": {"files": ["https://example.com/app.js"],
                           "endpoints": ["/api/v1/users", "/api/v2/orders"],
                           "secrets": []}}
    result = diff.compare(old, new)
    assert labels(section(result, "js-endpoints")["new"]) == ["/api/v2/orders"]
    assert labels(section(result, "js-secrets")["gone"]) == [
        "aws-access-key AKIA****OP in https://example.com/app.js"]
    # JavaScript is compared only when both files read it: one side without js data
    # means the phase did not run, not that every endpoint disappeared.
    def js_names(left, right):
        return [item["name"] for item in diff.compare(left, right)["sections"]
                if item["name"].startswith("js-")]

    assert js_names(BEFORE, AFTER) == []
    assert js_names(old, BEFORE) == []


def test_a_saved_scan_compares_with_itself(server, tmp_path, monkeypatch):
    """The keys the diff reads are the ones -o actually writes."""
    parsed = urllib.parse.urlsplit(server)
    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text(f"127.0.0.1:{parsed.port}\n", encoding="utf-8")
    out = tmp_path / "scan.json"
    monkeypatch.chdir(tmp_path)
    assert main(["-f", str(hosts_file), "-p", "", "-o", str(out), "--timeout", "3",
                 "-t", "2", "--checks", "--exposed", "--no-report", "--no-analysis",
                 "--quiet"]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    result = diff.compare(payload, payload)
    assert result["counts"]["total"] == 0
    assert main(["diff", str(out), str(out)]) == 0
