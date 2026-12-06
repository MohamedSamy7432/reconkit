"""Watch mode: the baseline only reports what is new."""
from reconkit.watch import compare, default_path, load, save, snapshot

PAYLOAD = {
    "target": "example.com",
    "scanned_at": "2026-12-01T00:00:00Z",
    "hosts": [{"name": "example.com", "ports": [80, 443]},
              {"name": "www.example.com", "ports": []}],
    "dirs": [{"host": "example.com", "path": "/admin"}],
    "checks": [{"type": "xss", "url": "http://example.com/s", "param": "q"}],
    "exposed": [],
    "takeover": [],
}


def test_snapshot_keeps_the_small_facts():
    snap = snapshot(PAYLOAD)
    assert snap["hosts"] == ["example.com", "www.example.com"]
    assert snap["ports"]["example.com"] == [80, 443]
    assert snap["dirs"] == ["example.com/admin"]
    assert snap["findings"] == ["check:xss:http://example.com/s:q"]


def test_first_run_reports_nothing_new():
    assert compare({}, snapshot(PAYLOAD)) == {}


def test_new_host_port_path_and_finding_are_reported():
    before = snapshot(PAYLOAD)
    later = snapshot({
        **PAYLOAD,
        "scanned_at": "2026-12-02T00:00:00Z",
        "hosts": [{"name": "example.com", "ports": [80, 443, 8080]},
                  {"name": "www.example.com", "ports": []},
                  {"name": "api.example.com", "ports": []}],
        "dirs": [{"host": "example.com", "path": "/admin"},
                 {"host": "example.com", "path": "/backup.zip"}],
        "checks": [{"type": "xss", "url": "http://example.com/s", "param": "q"},
                   {"type": "sqli", "url": "http://example.com/item", "param": "id"}],
    })
    changes = compare(before, later)
    assert changes["new_hosts"] == ["api.example.com"]
    assert changes["new_ports"] == ["example.com:8080"]
    assert changes["new_paths"] == ["example.com/backup.zip"]
    assert changes["new_findings"] == ["check:sqli:http://example.com/item:id"]
    assert changes["total"] == 4
    assert changes["since"] == "2026-12-01T00:00:00Z"


def test_no_change_is_reported_as_zero():
    snap = snapshot(PAYLOAD)
    changes = compare(snap, snap)
    assert changes["total"] == 0


def test_baseline_round_trips(tmp_path):
    path = tmp_path / "baseline" / "example.com.json"
    save(str(path), snapshot(PAYLOAD))
    assert load(str(path))["hosts"] == ["example.com", "www.example.com"]


def test_default_path_is_per_domain():
    assert default_path("example.com").endswith("example.com.json")
    assert default_path("a/b.example").endswith("a_b.example.json")
    assert load("/nonexistent/baseline.json") == {}
