"""Ranking, report rendering and display helpers."""
from reconkit import report

PAYLOAD = {
    "target": "example.test",
    "tool": {"name": "reconkit", "version": "1.6"},
    "scanned_at": "2026-12-06T00:00:00Z",
    "ports_tested": [80],
    "hosts": [{"name": "example.test", "alive": True, "scheme": "http", "status": 200,
               "server": "nginx", "title": "home", "tech": ["nginx"], "ip": "1.2.3.4",
               "ports": [80]}],
    "dirs": [{"host": "example.test", "path": "/admin", "status": 200, "size": 12,
              "redirect": ""}],
    "params": [{"url": "http://example.test/", "param": "q", "baseline": "200 1B",
                "with_param": "200 2B", "changed": "body changed"}],
    "exposed": [],
    "checks": [{"type": "sqli", "url": "http://example.test/i", "param": "id",
                "payload": "'", "evidence": "syntax error", "detail": "d"}],
    "ranked": [],
    "wayback": [{"url": "http://example.test/old?id=1", "params": ["id"]}],
    "js": {"files": ["http://example.test/app.js"], "endpoints": ["/api/v1/users"],
           "secrets": [{"file": "http://example.test/app.js", "kind": "aws-access-key",
                        "masked": "AKIA********OP", "context": "key AKIA********OP"}],
           "notes": []},
    "nuclei": {"ran": False, "installed": False, "version": "", "findings": []},
}


def test_rank_puts_flags_before_paths():
    ranked = report.rank_results(
        [{"host": "h", "path": "/.env", "check": "env", "size": 10}],
        [{"type": "flag", "url": "u", "param": "f", "evidence": "flag{x}"},
         {"type": "login-form", "url": "u2", "param": "", "evidence": "<form>"}],
        [{"url": "u", "param": "q", "baseline": "a", "with_param": "b"}],
        [{"host": "h", "path": "/x", "status": 200, "size": 5}])
    kinds = [row["kind"] for row in ranked]
    assert kinds[0] == "exposed-file"
    assert kinds.index("flag") < kinds.index("parameter") < kinds.index("path")


def test_target_does_not_double_the_query():
    assert report._target({"url": "http://h/a?id=1", "param": "id"}) == "http://h/a?id=1"
    assert report._target({"url": "http://h/a", "param": "id"}) == "http://h/a?id"


def test_reports_include_wayback_and_js(tmp_path):
    paths = report.write_reports(PAYLOAD, str(tmp_path))
    html = open(paths["html"], encoding="utf-8").read()
    markdown = open(paths["markdown"], encoding="utf-8").read()
    assert "Wayback" in html and "JavaScript" in html
    assert "Wayback" in markdown and "AKIA********OP" in markdown
    assert "AKIAABCDEFGHIJKLMNOP" not in html
