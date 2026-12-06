"""The read-only checks against the local fixture server."""
from reconkit import checks


def test_finds_sql_injection(server):
    rows, note = checks.check_target(server + "/item", "id", 3.0)
    kinds = [row["type"] for row in rows]
    assert "sqli" in kinds
    assert note == ""


def test_finds_reflected_xss(server):
    rows, _ = checks.check_target(server + "/search", "q", 3.0)
    assert any(row["type"] == "xss" for row in rows)


def test_finds_lfi_and_flag(server):
    rows, _ = checks.check_target(server + "/view", "file", 3.0)
    kinds = [row["type"] for row in rows]
    assert "lfi" in kinds
    assert "flag" in kinds


def test_finds_open_redirect(server):
    rows, _ = checks.check_target(server + "/go", "redirect", 3.0)
    redirects = [row for row in rows if row["type"] == "open-redirect"]
    assert redirects and "302" in redirects[0]["evidence"]


def test_login_form_quotes_the_password_form(server):
    rows, _ = checks.check_target(server + "/login", "", 3.0)
    login = [row for row in rows if row["type"] == "login-form"]
    assert login
    assert "frmLogin" in login[0]["evidence"]
    assert "frmSearch" not in login[0]["evidence"]


def test_run_checks_dedupes_per_endpoint(server):
    rows, note, pairs = checks.run_checks([server + "/view"], [], 3.0, 4)
    assert pairs > 0
    keys = [(row["type"], row["url"]) for row in rows if row["type"] != "flag"]
    assert len(keys) == len(set(keys))
