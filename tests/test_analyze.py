"""The shortlist that turns a finished scan into somewhere to start."""
from reconkit import analyze

PAYLOAD = {
    "target": "example.test",
    "tool": {"name": "reconkit", "version": "2.0"},
    "scanned_at": "2026-12-07T00:00:00Z",
    "hosts": [
        {"name": "example.test", "status": 200, "scheme": "https", "ports": []},
        {"name": "api.example.test", "status": 401, "scheme": "https", "ports": []},
    ],
    "dirs": [
        {"host": "example.test", "path": "/admin", "status": 401, "size": 0, "redirect": ""},
        {"host": "example.test", "path": "/go", "status": 302, "size": 0,
         "redirect": "https://elsewhere.test/"},
        {"host": "example.test", "path": "/blog/post", "status": 200, "size": 900,
         "redirect": ""},
    ],
    "params": [
        {"url": "https://example.test/item", "param": "id", "baseline": "200 10B",
         "with_param": "200 20B", "changed": "body"},
        {"url": "https://example.test/go", "param": "next", "baseline": "200 10B",
         "with_param": "302 0B", "changed": "status"},
    ],
    "exposed": [{"host": "example.test", "path": "/.env", "status": 200, "size": 33,
                 "check": "env"}],
    "checks": [{"type": "sqli", "url": "https://example.test/item?id=1", "param": "id",
                "payload": "'", "evidence": "syntax error near '", "detail": ""}],
    "takeover": None,
    "wayback": [{"url": "https://example.test/item?id=1", "params": ["id"]},
                {"url": "https://example.test/search?q=test", "params": ["q"]},
                {"url": "https://api.example.test/v2/users?id=5", "params": ["id"]},
                {"url": "https://elsewhere.test/out?id=1", "params": ["id"]}],
    "gau": None,
    "katana": None,
    "gf": None,
    "js": {"files": ["https://example.test/app.js"],
           "endpoints": ["/api/v1/orders?limit=10"],
           "secrets": [{"file": "https://example.test/app.js", "kind": "aws-access-key",
                        "masked": "AKIA****OP", "context": "key AKIA****OP"}]},
    "nuclei": {"ran": False, "installed": False, "version": "", "findings": []},
}


def _lead(shortlist, path, host="example.test"):
    for lead in shortlist["leads"]:
        if lead["host"] == host and lead["path"] == path:
            return lead
    raise AssertionError(f"no lead for {host}{path}: "
                         f"{[(row['host'], row['path']) for row in shortlist['leads']]}")


def test_shortlist_keeps_every_lead_on_a_scanned_host():
    shortlist = analyze.build_shortlist(PAYLOAD)
    hosts = {lead["host"] for lead in shortlist["leads"]}
    assert hosts == {"example.test", "api.example.test"}
    assert shortlist["total"] == len(shortlist["leads"])


def test_the_same_endpoint_from_three_sources_is_one_lead():
    shortlist = analyze.build_shortlist(PAYLOAD)
    same = [lead for lead in shortlist["leads"]
            if lead["host"] == "example.test" and lead["path"] == "/item"]
    assert len(same) == 1, same
    lead = same[0]
    assert lead["kind"] == "verified"
    assert lead["params"] == ["id"]
    assert set(lead["sources"]) == {"checks", "params", "wayback"}
    assert any("syntax error" in reason for reason in lead["why"])


def test_a_host_the_scan_never_touched_is_dropped():
    shortlist = analyze.build_shortlist(PAYLOAD)
    assert all(lead["host"] != "elsewhere.test" for lead in shortlist["leads"])
    assert all("elsewhere.test" not in lead["url"] for lead in shortlist["leads"])


def test_kinds_cover_admin_api_redirect_parameter_and_exposed():
    shortlist = analyze.build_shortlist(PAYLOAD)
    kinds = {lead["kind"] for lead in shortlist["leads"]}
    for expected in ("admin", "api", "redirect", "parameter", "exposed-file", "secret"):
        assert expected in kinds, (expected, kinds)
    assert _lead(shortlist, "/admin")["kind"] == "admin"
    assert _lead(shortlist, "/v2/users", host="api.example.test")["kind"] == "api"
    assert _lead(shortlist, "/go")["kind"] == "redirect"
    assert _lead(shortlist, "/search")["kind"] == "parameter"
    assert _lead(shortlist, "/blog/post")["kind"] == "path"


def test_verified_and_exposed_beat_a_plain_path():
    shortlist = analyze.build_shortlist(PAYLOAD)
    scores = {lead["kind"]: lead["score"] for lead in shortlist["leads"]}
    assert scores["verified"] > scores["exposed-file"] > scores["admin"] > scores["path"]
    assert shortlist["leads"][0]["kind"] == "verified"


def test_why_lines_say_what_the_scan_saw():
    shortlist = analyze.build_shortlist(PAYLOAD)
    admin = _lead(shortlist, "/admin")
    assert any("administrative" in reason for reason in admin["why"])
    assert any("401" in reason for reason in admin["why"])
    redirect = _lead(shortlist, "/go")
    assert any("redirect" in reason for reason in redirect["why"])
    assert any("next" in reason for reason in redirect["why"])


def test_markdown_groups_by_host_and_starts_with_the_top_leads():
    lines = analyze.markdown_lines(analyze.build_shortlist(PAYLOAD))
    text = "\n".join(lines)
    assert text.startswith("# reconkit analysis - example.test")
    assert "## At a glance" in text and "| verified | 1 |" in text
    assert "## Start here" in text
    assert "## example.test" in text and "## api.example.test" in text
    assert text.index("## Start here") < text.index("## example.test")
    assert "- why: " in text and "- try: " in text
    assert "only what the server answered" in text.lower()


def test_a_scan_that_found_nothing_still_explains_itself():
    empty = {"target": "quiet.test", "hosts": [], "tool": {"version": "2.0"}}
    shortlist = analyze.build_shortlist(empty)
    assert shortlist["total"] == 0
    text = "\n".join(analyze.markdown_lines(shortlist))
    assert "## Nothing stood out" in text
    assert analyze.summary_lines(shortlist) == [
        "nothing stood out - the scan collected nothing that looks like a place to start"]


def test_one_host_cannot_fill_the_whole_file():
    payload = {"target": "big.test",
               "hosts": [{"name": "big.test", "status": 200, "scheme": "https"}],
               "dirs": [{"host": "big.test", "path": f"/page{index}", "status": 200,
                         "size": 10 + index, "redirect": ""} for index in range(40)]}
    shortlist = analyze.build_shortlist(payload)
    assert shortlist["total"] == 40
    assert shortlist["shown"] == analyze.MAX_PER_HOST
    assert len(shortlist["hosts"][0]["leads"]) == analyze.MAX_PER_HOST
    assert "lower-scoring one(s) left out" in "\n".join(analyze.markdown_lines(shortlist))


def test_write_analysis_writes_a_markdown_file(tmp_path):
    shortlist = analyze.build_shortlist(PAYLOAD)
    path = analyze.write_analysis(shortlist, str(tmp_path))
    assert path.startswith(str(tmp_path))
    assert "reconkit-analysis-example.test-" in path
    assert path.endswith(".md")
    text = open(path, encoding="utf-8").read()
    assert text.startswith("# reconkit analysis - example.test")
    assert text.endswith("\n")


def test_summary_lines_stay_short():
    shortlist = analyze.build_shortlist(PAYLOAD)
    lines = analyze.summary_lines(shortlist, limit=3)
    assert len(lines) <= 7
    assert lines[0].startswith("1. [verified]")
    assert any("more in the file" in line for line in lines)


def test_a_catch_all_server_is_one_lead_not_forty():
    """A soft 404 answers every path with the same page; that is one lead, not forty."""
    payload = {"target": "soft.test",
               "hosts": [{"name": "soft.test", "status": 200, "scheme": "https"}],
               "dirs": [{"host": "soft.test", "path": f"/admin/{name}", "status": 200,
                         "size": 8192, "redirect": ""}
                        for name in ("1", "backup", "config", "db", "logs", "old")]}
    shortlist = analyze.build_shortlist(payload)
    assert shortlist["total"] == 1, [(row["path"], row["score"]) for row in shortlist["leads"]]
    lead = shortlist["leads"][0]
    assert lead["catch_all"] == 5
    assert any("answered the same HTTP 200" in reason for reason in lead["why"])


def test_identical_guarded_answers_collapse_to_one_lead():
    """A host answering every path with the same 68-byte 401 is one lead, not five."""
    payload = {"target": "api.example.test",
               "hosts": [{"name": "api.example.test", "status": 200, "scheme": "https"}],
               "dirs": [{"host": "api.example.test", "path": path, "status": 401,
                         "size": 68, "redirect": ""}
                        for path in ("/v1/budgets", "/v1/accounts", "/admin", "/.env.local",
                                     "/actuator/health")]}
    shortlist = analyze.build_shortlist(payload)
    assert shortlist["total"] == 1, [(row["path"], row["status"]) for row in shortlist["leads"]]
    lead = shortlist["leads"][0]
    assert lead["catch_all"] == 4
    assert lead["kind"] == "status"
    assert any("guards every path alike" in reason for reason in lead["why"])


def test_identical_login_pages_collapse_and_keep_the_admin_lead():
    """The real run: /admin.* all served the same 38.2 kB login page."""
    payload = {"target": "app.example.test",
               "hosts": [{"name": "app.example.test", "status": 200, "scheme": "https"}],
               "dirs": [{"host": "app.example.test", "path": path, "status": 200,
                         "size": 39120, "redirect": ""}
                        for path in ("/admin", "/admin/", "/admin.php", "/admin/backup",
                                     "/admin/config")] +
                       [{"host": "app.example.test", "path": "/users/sign_up", "status": 200,
                         "size": 2100, "redirect": ""}]}
    shortlist = analyze.build_shortlist(payload)
    assert shortlist["total"] == 2, [(row["path"], row["kind"]) for row in shortlist["leads"]]
    admin = _lead(shortlist, "/admin", host="app.example.test")
    assert admin["kind"] == "admin"
    assert admin["catch_all"] == 4
    assert any("answers every path alike" in reason for reason in admin["why"])
    assert _lead(shortlist, "/users/sign_up", host="app.example.test")["kind"] == "auth"


def test_a_redirect_to_the_sign_in_page_is_an_auth_lead():
    payload = {"target": "app.example.test",
               "hosts": [{"name": "app.example.test", "status": 200, "scheme": "https"}],
               "dirs": [{"host": "app.example.test", "path": "/admin", "status": 302,
                         "size": 0, "redirect": "/users/sign_in"}]}
    lead = _lead(analyze.build_shortlist(payload), "/admin", host="app.example.test")
    assert lead["kind"] == "auth", lead
    assert any("sign-in page" in reason for reason in lead["why"])
    assert not any("administrative" in reason for reason in lead["why"])


def test_paths_with_different_statuses_do_not_collapse_together():
    payload = {"target": "mixed.test",
               "hosts": [{"name": "mixed.test", "status": 200, "scheme": "https"}],
               "dirs": [{"host": "mixed.test", "path": path, "status": status, "size": 68,
                         "redirect": ""}
                        for path, status in (("/a", 401), ("/b", 403), ("/c", 500))]}
    shortlist = analyze.build_shortlist(payload)
    assert shortlist["total"] == 3, [(row["path"], row["status"]) for row in shortlist["leads"]]


def test_a_row_without_a_size_is_never_collapsed():
    """Redirects carry no body size; collapsing them would hide the interesting one."""
    payload = {"target": "redir.test",
               "hosts": [{"name": "redir.test", "status": 200, "scheme": "https"}],
               "dirs": [{"host": "redir.test", "path": path, "status": 302, "size": 0,
                         "redirect": "/home"}
                        for path in ("/a", "/b", "/c", "/d")]}
    shortlist = analyze.build_shortlist(payload)
    assert shortlist["total"] == 4
