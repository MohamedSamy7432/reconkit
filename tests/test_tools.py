"""The optional external tools: parsed output, and a clean skip when they are missing."""
import subprocess

import pytest

from reconkit import gau, gf, katana


class FakeRun:
    def __init__(self, stdout="", returncode=0):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = returncode


@pytest.fixture
def no_binary(monkeypatch):
    for module in (gau, katana, gf):
        monkeypatch.setattr(module.shutil, "which", lambda name: None)


@pytest.fixture
def has_binary(monkeypatch):
    for module in (gau, katana, gf):
        monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/local/bin/" + name)


def test_gau_is_skipped_when_it_is_not_installed(no_binary):
    urls, note = gau.gau_urls("example.com", 1)
    assert urls == []
    assert note == "not installed"


def test_gau_keeps_pages_and_drops_assets(has_binary, monkeypatch):
    out = "\n".join(["https://example.com/a.php?id=1", "https://example.com/logo.png",
                     "https://example.com/b", "https://example.com/a.php?id=1", "not a url"])
    monkeypatch.setattr(gau.subprocess, "run", lambda *a, **k: FakeRun(out))
    urls, note = gau.gau_urls("example.com", 1)
    assert urls == ["https://example.com/a.php?id=1", "https://example.com/b"]
    assert note == ""


def test_gau_survives_a_failing_binary(has_binary, monkeypatch):
    def boom(*args, **kwargs):
        raise subprocess.TimeoutExpired("gau", 1)

    monkeypatch.setattr(gau.subprocess, "run", boom)
    assert gau.gau_urls("example.com", 1) == ([], "failed")


def test_katana_without_seeds_does_nothing(no_binary):
    assert katana.katana_urls([], 1) == ([], "no seeds")


def test_katana_is_skipped_when_it_is_not_installed(no_binary):
    urls, note = katana.katana_urls(["https://example.com"], 1)
    assert urls == []
    assert note == "not installed"


def test_katana_keeps_http_urls_only(has_binary, monkeypatch):
    out = "\n".join(["https://example.com/one", "javascript:void(0)",
                     "https://example.com/two", "https://example.com/one"])
    monkeypatch.setattr(katana.subprocess, "run", lambda *a, **k: FakeRun(out))
    urls, note = katana.katana_urls(["https://example.com"], 1)
    assert urls == ["https://example.com/one", "https://example.com/two"]
    assert note == ""


def test_gf_is_skipped_when_it_is_not_installed(no_binary):
    urls, note = gf.gf_filter(["https://example.com/?id=1"])
    assert urls == []
    assert note == "not installed"


def test_gf_keeps_the_urls_a_pattern_matched(has_binary, monkeypatch):
    def fake_run(args, **kwargs):
        if args[1] == "sqli":
            return FakeRun("https://example.com/item?id=1")
        if args[1] == "redirect":
            return FakeRun("https://example.com/go?next=/admin")
        return FakeRun("")

    monkeypatch.setattr(gf.subprocess, "run", fake_run)
    urls, note = gf.gf_filter(["https://example.com/item?id=1",
                               "https://example.com/go?next=/admin",
                               "https://example.com/plain"])
    assert sorted(urls) == ["https://example.com/go?next=/admin",
                            "https://example.com/item?id=1"]
    assert "sqli 1" in note and "redirect 1" in note


def test_gf_reports_no_matches(has_binary, monkeypatch):
    monkeypatch.setattr(gf.subprocess, "run", lambda *a, **k: FakeRun(""))
    assert gf.gf_filter(["https://example.com/plain"]) == ([], "no matches")
