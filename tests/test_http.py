"""Request building: parameter replacement, header merging, masking."""
import urllib.parse

from reconkit import http


def test_with_param_appends_when_absent():
    url = http._with_param("http://h/a", "id", "1")
    assert url == "http://h/a?id=1"


def test_with_param_replaces_existing_value():
    url = http._with_param("http://h/a?id=1&x=2", "id", "reconkit'")
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    assert query["id"] == ["reconkit'"]
    assert query["x"] == ["2"]
    assert url.count("id=") == 1


def test_mask_keeps_ends_only():
    masked = http.mask("AKIAABCDEFGHIJKLMNOP")
    assert masked.startswith("AKIA")
    assert masked.endswith("OP")
    assert "ABCDEF" not in masked


def test_headers_merge_user_values():
    http.REQUEST_HEADERS.clear()
    http.REQUEST_HEADERS["Cookie"] = "session=abc"
    headers = http._headers()
    assert headers["Cookie"] == "session=abc"
    assert "User-Agent" in headers
    http.REQUEST_HEADERS.clear()
