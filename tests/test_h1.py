"""The HackerOne scaffold: a complete draft, or a refusal that says what is missing."""
import json

from reconkit import h1
from reconkit.cli import main

FINDING = {
    "title": "Reflected XSS on the search page",
    "severity": "high",
    "asset": "https://shop.example.com/search",
    "weakness": "CWE-79 Cross-site Scripting (XSS) - Reflected",
    "summary": "The q parameter is echoed into the page without encoding.",
    "steps": ["Open https://shop.example.com/search?q=test",
              "Replace test with \"><script>alert(1)</script>"],
    "poc": {"request": "GET /search?q=%22%3E%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\n"
                       "Host: shop.example.com",
            "response": "HTTP/1.1 200 OK\n\n<p>results for \"><script>alert(1)</script></p>"},
    "impact": "Script runs in the victim's session and can read the cart and the session cookie.",
    "remediation": "Encode the parameter on output and set a Content-Security-Policy.",
    "references": ["https://owasp.org/www-community/attacks/xss/"],
}


def write(tmp_path, data):
    path = tmp_path / "finding.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_a_complete_finding_renders_every_section():
    text = h1.render(FINDING)
    for heading in ("# Reflected XSS on the search page", "**Severity:** High",
                    "**Affected asset:** https://shop.example.com/search", "## Summary",
                    "## Steps to reproduce", "## Proof of concept", "## Impact",
                    "## Remediation", "## References"):
        assert heading in text
    assert "1. Open https://shop.example.com/search?q=test" in text
    assert "2. Replace test" in text
    assert "**Request**" in text and "**Response**" in text
    assert "Host: shop.example.com" in text


def test_a_finding_file_writes_a_draft(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = write(tmp_path, FINDING)
    code = main(["h1", "--finding", str(path)])
    assert code == 0
    draft = (tmp_path / "hackerone-reflected-xss-on-the-search-page.md").read_text(encoding="utf-8")
    assert draft.startswith("# Reflected XSS on the search page")
    assert "## Proof of concept" in draft


def test_missing_sections_are_refused_and_nothing_is_written(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    path = write(tmp_path, {"title": "Only a title"})
    code = main(["h1", "--finding", str(path)])
    assert code == 1
    assert not list(tmp_path.glob("hackerone-*.md"))
    err = capsys.readouterr().err
    assert "missing severity" in err
    assert "missing proof of concept" in err


def test_a_poc_without_a_response_is_refused(tmp_path):
    data = dict(FINDING, poc={"request": "GET / HTTP/1.1"})
    problems = h1.validate(data)
    assert "proof of concept is missing its response" in problems


def test_a_severity_outside_hackerones_set_is_refused(tmp_path):
    data = dict(FINDING, severity="very bad")
    problems = h1.validate(data)
    assert any("severity must be one of" in problem for problem in problems)


def test_flags_build_the_same_draft(tmp_path):
    out = tmp_path / "draft.md"
    code = main([
        "h1",
        "--title", "IDOR on an invoice",
        "--severity", "medium",
        "--asset", "https://api.example.com/invoices/1",
        "--summary", "Any signed-in user can read another user's invoice.",
        "--steps", "Sign in as user A",
        "--steps", "Request /invoices/2",
        "--poc", "GET /invoices/2 -> 200 with user B's invoice",
        "--impact", "Personal data of other customers is readable.",
        "--reference", "https://cwe.mitre.org/data/definitions/639.html",
        "--out", str(out),
    ])
    assert code == 0
    text = out.read_text(encoding="utf-8")
    assert "IDOR on an invoice" in text
    assert "1. Sign in as user A" in text and "2. Request /invoices/2" in text
    assert "cwe.mitre.org" in text


def test_a_flag_overrides_the_file(tmp_path):
    data = dict(FINDING, severity="low")
    path = write(tmp_path, data)
    out = tmp_path / "draft.md"
    code = main(["h1", "--finding", str(path), "--severity", "critical", "--out", str(out)])
    assert code == 0
    assert "**Severity:** Critical" in out.read_text(encoding="utf-8")


def test_a_broken_finding_file_says_so(tmp_path, capsys):
    path = tmp_path / "finding.json"
    path.write_text("{not json", encoding="utf-8")
    code = main(["h1", "--finding", str(path)])
    assert code == 1
    assert "not valid JSON" in capsys.readouterr().err
