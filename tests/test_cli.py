"""End-to-end smoke tests: the whole pipeline runs against the local fixture server.

These exist because unit tests of each module can still miss the wiring between
them (a refactor once dropped a @dataclass decorator and only the full run
noticed). Nothing here touches the internet.
"""
import json
import urllib.parse

from reconkit.cli import main
from reconkit.probe import Host, split_host


def test_host_takes_keyword_arguments():
    host = Host(name="127.0.0.1", ip="127.0.0.1")
    assert host.name == "127.0.0.1"
    assert host.ip == "127.0.0.1"
    assert host.alive is False
    assert host.tech == []
    assert host.ports == []


def test_split_host_reads_an_optional_port():
    assert split_host("127.0.0.1:8080") == ("127.0.0.1", 8080)
    assert split_host("example.com") == ("example.com", None)
    assert split_host("2001:db8::1") == ("2001:db8::1", None)


def test_plain_scan_runs_against_the_local_fixture(server, tmp_path):
    parsed = urllib.parse.urlsplit(server)
    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text(f"127.0.0.1:{parsed.port}\n", encoding="utf-8")
    out = tmp_path / "scan.json"

    code = main([
        "-f", str(hosts_file),
        "-p", str(parsed.port),
        "-o", str(out),
        "--timeout", "3",
        "-t", "2",
        "--no-report",
        "--quiet",
    ])

    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["tool"]["name"] == "reconkit"
    host = payload["hosts"][0]
    assert host["name"] == f"127.0.0.1:{parsed.port}"
    assert host["status"] == 200
    assert parsed.port in host["ports"]
    assert host["final_url"].startswith("http://127.0.0.1")


def test_full_scan_with_checks_writes_a_report(server, tmp_path, monkeypatch):
    parsed = urllib.parse.urlsplit(server)
    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text(f"127.0.0.1:{parsed.port}\n", encoding="utf-8")
    out = tmp_path / "scan.json"
    monkeypatch.chdir(tmp_path)

    code = main([
        "-f", str(hosts_file),
        "-p", "",
        "-o", str(out),
        "--timeout", "3",
        "-t", "2",
        "--checks",
        "--exposed",
        "--js",
        "--quiet",
    ])

    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["ports_tested"] == []
    assert parsed.port not in payload["ports_tested"]
    # the fixture leaks a .env and an API key in app.js, so both phases must find something
    assert any(item["path"] == "/.env" for item in payload["exposed"])
    assert payload["js"]["files"], payload["js"]
    assert payload["checks"], payload["checks"]
    report = payload["report"]
    assert (tmp_path / report["html"]).is_file()
    assert (tmp_path / report["markdown"]).is_file()
