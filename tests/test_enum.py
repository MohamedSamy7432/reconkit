"""Name handling and source fallbacks in the enumeration phase."""
import io
import json
import urllib.error

import pytest

from reconkit import enum, http


def test_normalise_keeps_known_hosts():
    assert enum.normalise("Api.Example.COM", "example.com") == "api.example.com"


def test_normalise_drops_other_domains():
    assert enum.normalise("evil.test", "example.com") is None


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def fake_urlopen(routes):
    """urlopen that answers by URL substring; a route of None raises a 502."""
    calls = []

    def opener(req, *args, **kwargs):
        target = req if isinstance(req, str) else req.full_url
        calls.append(target)
        for needle, payload in routes.items():
            if needle in target:
                if payload is None:
                    raise urllib.error.HTTPError(target, 502, "Bad Gateway", {}, None)
                return FakeResponse(json.dumps(payload).encode())
        raise urllib.error.HTTPError(target, 404, "Not Found", {}, None)

    return opener, calls


@pytest.fixture(autouse=True)
def no_retry_sleep(monkeypatch):
    monkeypatch.setattr(http.time, "sleep", lambda *_: None)


def test_crt_down_falls_back_to_certspotter(monkeypatch):
    routes = {
        "crt.sh": None,
        "api.certspotter.com": [{"dns_names": ["reddit.com", "*.reddit.com", "www.reddit.com"]}],
        "otx.alienvault.com": {"passive_dns": [{"hostname": "otx-only.reddit.com"}]},
    }
    opener, calls = fake_urlopen(routes)
    monkeypatch.setattr(http.urllib.request, "urlopen", opener)

    names = enum.enumerate_subdomains("reddit.com", ["crt"], 1, quiet=True)

    assert names == ["reddit.com", "www.reddit.com"]
    assert any("api.certspotter.com" in call for call in calls)
    assert not any("otx.alienvault.com" in call for call in calls)


def test_falls_through_to_otx_when_certspotter_is_down(monkeypatch):
    routes = {
        "crt.sh": None,
        "api.certspotter.com": None,
        "otx.alienvault.com": {"passive_dns": [{"hostname": "mail.reddit.com"},
                                               {"hostname": "*.reddit.com"}]},
    }
    opener, calls = fake_urlopen(routes)
    monkeypatch.setattr(http.urllib.request, "urlopen", opener)

    names = enum.enumerate_subdomains("reddit.com", ["crt"], 1, quiet=True)

    assert names == ["mail.reddit.com", "reddit.com"]
    assert any("otx.alienvault.com" in call for call in calls)


def test_working_crt_skips_the_fallbacks(monkeypatch):
    routes = {
        "crt.sh": [{"name_value": "a.reddit.com\nb.reddit.com"}],
        "api.certspotter.com": [{"dns_names": ["fallback.reddit.com"]}],
        "otx.alienvault.com": {"passive_dns": [{"hostname": "otx.reddit.com"}]},
    }
    opener, calls = fake_urlopen(routes)
    monkeypatch.setattr(http.urllib.request, "urlopen", opener)

    names = enum.enumerate_subdomains("reddit.com", ["crt"], 1, quiet=True)

    assert names == ["a.reddit.com", "b.reddit.com", "reddit.com"]
    assert not any("certspotter" in call for call in calls)


def test_every_source_down_still_returns_the_base_domain(monkeypatch):
    routes = {"crt.sh": None, "api.certspotter.com": None, "otx.alienvault.com": None}
    opener, _ = fake_urlopen(routes)
    monkeypatch.setattr(http.urllib.request, "urlopen", opener)

    assert enum.enumerate_subdomains("reddit.com", ["crt"], 1, quiet=True) == ["reddit.com"]


def test_wildcard_dns_skips_the_brute_force_pass(monkeypatch):
    monkeypatch.setattr(enum, "wildcard_ip", lambda domain, timeout: "151.101.161.140")

    def explode(*args, **kwargs):
        raise AssertionError("brute force ran on a wildcard domain")

    monkeypatch.setattr(enum, "from_bruteforce", explode)

    assert enum.enumerate_subdomains("reddit.com", ["brute"], 1, quiet=True) == ["reddit.com"]
