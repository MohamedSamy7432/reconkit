"""Scope guard: which hosts may be contacted, and which are only listed."""
import json
import pathlib
import urllib.parse

import pytest

from reconkit import scope
from reconkit.cli import main

SCOPE = """# a program's scope, as a program page usually writes it
example.com
*.shop.example.com
https://api.example.com/v1
203.0.113.10
"""


@pytest.fixture
def rules(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text(SCOPE, encoding="utf-8")
    return scope.load_scope(str(path))


def test_a_wildcard_covers_subdomains_but_not_the_apex(rules):
    assert scope.match(rules, "shop.example.com")[0] is False
    assert scope.match(rules, "a.shop.example.com")[0] is True
    assert scope.match(rules, "a.b.shop.example.com")[0] is True
    assert scope.match(rules, "notshop.example.com")[0] is False
    assert scope.match(rules, "shop.example.com.evil.test")[0] is False


def test_a_bare_domain_is_the_exact_host_only(rules):
    allowed, reason = scope.match(rules, "example.com")
    assert allowed is True
    assert "exact host" in reason
    assert scope.match(rules, "www.example.com")[0] is False
    assert "no scope entry" in scope.match(rules, "www.example.com")[1]


def test_a_full_url_entry_covers_its_host(rules):
    assert scope.match(rules, "api.example.com")[0] is True
    assert "full URL entry" in scope.match(rules, "api.example.com")[1]


def test_ports_case_and_trailing_dots_do_not_change_the_answer(rules):
    assert scope.match(rules, "API.Example.COM")[0] is True
    assert scope.match(rules, "example.com:8443")[0] is True
    assert scope.match(rules, "example.com.")[0] is True
    assert scope.match(rules, "203.0.113.10:443")[0] is True


def test_an_ip_is_exact(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("203.0.113.10\n", encoding="utf-8")
    loaded = scope.load_scope(str(path))
    assert scope.match(loaded, "203.0.113.10")[0] is True
    assert scope.match(loaded, "203.0.113.11")[0] is False


def test_a_star_entry_allows_everything(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("*\n", encoding="utf-8")
    loaded = scope.load_scope(str(path))
    assert scope.match(loaded, "anything.example") == (True, "every host (*)")


def test_comments_and_blank_lines_are_ignored_and_an_empty_file_is_refused(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("# only a comment\n\n   \n", encoding="utf-8")
    with pytest.raises(ValueError):
        scope.load_scope(str(path))


def test_a_line_without_a_host_is_an_error(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("https://\n", encoding="utf-8")
    with pytest.raises(ValueError):
        scope.load_scope(str(path))


def test_one_line_can_hold_several_entries(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("example.com, *.shop.example.com\n203.0.113.10\n", encoding="utf-8")
    loaded = scope.load_scope(str(path))
    assert [rule["host"] for rule in loaded] == ["example.com", "shop.example.com", "203.0.113.10"]
    assert scope.match(loaded, "a.shop.example.com")[0] is True
    assert scope.match(loaded, "www.example.com")[0] is False


def test_filter_hosts_keeps_the_reason_for_each_block(rules):
    inside, outside = scope.filter_hosts(
        ["example.com", "www.example.com", "a.shop.example.com"], rules)
    assert inside == ["example.com", "a.shop.example.com"]
    assert outside == [{"host": "www.example.com", "reason": "no scope entry covers this host"}]


def test_out_of_scope_hosts_are_never_resolved_or_probed(tmp_path, monkeypatch):
    """The whole point: a blocked host gets no DNS lookup and no request."""
    seen = {"resolve": [], "probe": []}

    def fake_resolve(names, threads):
        seen["resolve"].extend(names)
        return {name: "127.0.0.1" for name in names}

    def fake_probe(host, ip, timeout):
        seen["probe"].append(host.name)
        host.ip = ip
        host.status = 200
        host.scheme = "http"
        return host

    monkeypatch.setattr("reconkit.cli.resolve", fake_resolve)
    monkeypatch.setattr("reconkit.cli.http_probe", fake_probe)
    monkeypatch.setattr("reconkit.cli.scan_ports", lambda *a, **k: [])

    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text("in.example.com\nout.example.org\n", encoding="utf-8")
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("*.example.com\n", encoding="utf-8")
    out = tmp_path / "scan.json"

    code = main(["-f", str(hosts_file), "--scope", str(scope_file), "-o", str(out),
                 "--no-report", "--no-analysis", "--quiet", "-p", "80"])

    assert code == 0
    assert seen["resolve"] == ["in.example.com"]
    assert seen["probe"] == ["in.example.com"]
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["scope"]["in_scope"] == ["in.example.com"]
    assert payload["scope"]["out_of_scope"] == [
        {"host": "out.example.org", "reason": "no scope entry covers this host"}]
    assert [host["name"] for host in payload["hosts"]] == ["in.example.com"]


def test_a_real_run_lists_the_blocked_host_in_the_report(server, tmp_path, monkeypatch):
    parsed = urllib.parse.urlsplit(server)
    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text(f"127.0.0.1:{parsed.port}\nlocalhost:{parsed.port}\n", encoding="utf-8")
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("127.0.0.1\n", encoding="utf-8")
    out = tmp_path / "scan.json"
    monkeypatch.chdir(tmp_path)

    code = main(["-f", str(hosts_file), "--scope", str(scope_file), "-o", str(out),
                 "--timeout", "3", "-t", "2", "-p", "", "--quiet"])

    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert [host["name"] for host in payload["hosts"]] == [f"127.0.0.1:{parsed.port}"]
    assert payload["scope"]["out_of_scope"][0]["host"] == f"localhost:{parsed.port}"
    markdown = (tmp_path / payload["report"]["markdown"]).read_text(encoding="utf-8")
    assert "Out of scope - never contacted" in markdown
    assert f"localhost:{parsed.port}" in markdown
    html = (tmp_path / payload["report"]["html"]).read_text(encoding="utf-8")
    assert "Out of scope - never contacted" in html


def test_a_scope_file_with_nothing_in_it_stops_the_run(tmp_path):
    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text("example.com\n", encoding="utf-8")
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("# empty\n", encoding="utf-8")
    code = main(["-f", str(hosts_file), "--scope", str(scope_file), "--no-report", "--quiet"])
    assert code == 1


def test_the_scan_workflow_passes_a_scope_input_through():
    """The Actions run has to reach the same guard, or a scan from the UI ignores it."""
    workflow = (pathlib.Path(__file__).resolve().parents[1]
                / ".github" / "workflows" / "recon.yml").read_text(encoding="utf-8")
    assert "      scope:\n" in workflow
    assert "SCOPE: ${{ inputs.scope }}" in workflow
    assert "args+=(--scope scope.txt)" in workflow
    assert r"scope \`${SCOPE_SET}\`" in workflow


def test_the_shortlist_never_names_a_blocked_host(server, tmp_path, monkeypatch):
    """The analysis is a new stage, so it has to obey the same scope guard."""
    monkeypatch.setattr("reconkit.cli.load_wordlist", lambda *a, **k: ["/admin", "/.env"])
    parsed = urllib.parse.urlsplit(server)
    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text(f"127.0.0.1:{parsed.port}\nlocalhost:{parsed.port}\n", encoding="utf-8")
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("127.0.0.1\n", encoding="utf-8")
    out = tmp_path / "scan.json"
    monkeypatch.chdir(tmp_path)

    code = main(["-f", str(hosts_file), "--scope", str(scope_file), "-o", str(out),
                 "--timeout", "3", "-t", "2", "-p", "", "--dir-brute", "--quiet"])

    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    analysis = payload["analysis"]
    assert analysis["total"] >= 1
    assert all(lead["host"] == f"127.0.0.1:{parsed.port}" for lead in analysis["leads"])
    text = (tmp_path / analysis["markdown"]).read_text(encoding="utf-8")
    assert "localhost" not in text


def test_a_scope_entry_that_names_a_host_is_also_a_target(rules):
    """The scope file is a target list too, not only an allow list."""
    assert scope.scan_targets(rules) == ["example.com", "api.example.com", "203.0.113.10"]


def test_a_wildcard_or_a_star_names_no_host_to_scan(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("*.example.com\n*\n", encoding="utf-8")
    assert scope.scan_targets(scope.load_scope(str(path))) == []


def _fake_scan(monkeypatch, seen, enumerated):
    def fake_resolve(names, threads):
        seen["resolve"].extend(names)
        return {name: "127.0.0.1" for name in names}

    def fake_probe(host, ip, timeout):
        seen["probe"].append(host.name)
        host.ip = ip
        host.status = 200
        host.scheme = "http"
        return host

    monkeypatch.setattr("reconkit.cli.enumerate_subdomains",
                        lambda *args, **kwargs: list(enumerated))
    monkeypatch.setattr("reconkit.cli.resolve", fake_resolve)
    monkeypatch.setattr("reconkit.cli.http_probe", fake_probe)
    monkeypatch.setattr("reconkit.cli.scan_ports", lambda *a, **k: [])


def test_a_scope_entry_on_another_domain_is_scanned(tmp_path, monkeypatch):
    """The defect a real run found: staging hosts on another domain were never scanned."""
    seen = {"resolve": [], "probe": []}
    _fake_scan(monkeypatch, seen, ["www.example.com", "example.com"])

    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("staging.example.net\n*.example.com\n", encoding="utf-8")
    out = tmp_path / "scan.json"

    code = main(["-d", "example.com", "--scope", str(scope_file), "-o", str(out),
                 "--no-report", "--no-analysis", "--quiet", "-p", "80"])

    assert code == 0
    # the named host and the enumerated subdomain are scanned; the host nothing covers
    # is never resolved and never probed
    assert seen["resolve"] == ["staging.example.net", "www.example.com"]
    assert seen["probe"] == ["staging.example.net", "www.example.com"]
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["scope"]["named_targets"] == ["staging.example.net"]
    assert payload["scope"]["in_scope"] == ["staging.example.net", "www.example.com"]
    assert payload["scope"]["out_of_scope"] == [
        {"host": "example.com", "reason": "no scope entry covers this host"}]


def test_a_named_host_enumeration_also_finds_is_not_scanned_twice(tmp_path, monkeypatch):
    seen = {"resolve": [], "probe": []}
    _fake_scan(monkeypatch, seen, ["staging.example.net"])

    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("staging.example.net\n", encoding="utf-8")
    out = tmp_path / "scan.json"

    code = main(["-d", "example.net", "--scope", str(scope_file), "-o", str(out),
                 "--no-report", "--no-analysis", "--quiet", "-p", "80"])

    assert code == 0
    assert seen["probe"] == ["staging.example.net"]
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["scope"]["named_targets"] == []
    assert [host["name"] for host in payload["hosts"]] == ["staging.example.net"]


def test_the_report_lists_the_hosts_the_scope_file_named(tmp_path, monkeypatch):
    seen = {"resolve": [], "probe": []}
    _fake_scan(monkeypatch, seen, ["example.com"])
    monkeypatch.chdir(tmp_path)

    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("example.com\nstaging.example.net\n", encoding="utf-8")
    out = tmp_path / "scan.json"

    code = main(["-d", "example.com", "--scope", str(scope_file), "-o", str(out),
                 "--quiet", "-p", "80"])

    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    markdown = (tmp_path / payload["report"]["markdown"]).read_text(encoding="utf-8")
    assert "Named in the scope file and scanned" in markdown
    assert "staging.example.net" in markdown
    html = (tmp_path / payload["report"]["html"]).read_text(encoding="utf-8")
    assert "Named in the scope file and scanned" in html
