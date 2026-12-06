"""Name handling in the enumeration phase."""
from reconkit import enum


def test_normalise_keeps_known_hosts():
    assert enum.normalise("Api.Example.COM", "example.com") == "api.example.com"


def test_normalise_drops_other_domains():
    assert enum.normalise("evil.test", "example.com") is None
