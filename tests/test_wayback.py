"""Wayback CDX parsing, without touching the network."""
import io
import json

from reconkit import wayback


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_parses_rows_and_drops_assets(monkeypatch):
    rows = [["original"], ["http://h/a.php?x=1"], ["http://h/logo.png"],
            ["http://h/b?id=2"], ["http://h/a.php?x=1"]]
    monkeypatch.setattr(wayback.urllib.request, "urlopen",
                        lambda *a, **k: FakeResponse(json.dumps(rows).encode()))
    urls, note = wayback.wayback_urls("h", 1)
    assert urls == ["http://h/a.php?x=1", "http://h/b?id=2"]
    assert note == ""


def test_unreadable_answer_is_reported(monkeypatch):
    monkeypatch.setattr(wayback.urllib.request, "urlopen",
                        lambda *a, **k: FakeResponse(b"<html>nope"))
    urls, note = wayback.wayback_urls("h", 1)
    assert urls == []
    assert "unavailable" in note
