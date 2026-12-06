"""JavaScript analysis: endpoints and masked secrets."""
from reconkit import js


def test_finds_endpoints_and_masks_secrets(server):
    result = js.js_scan([server + "/"], 3.0)
    assert result["files"]
    assert "/api/v1/users" in result["endpoints"]
    kinds = [secret["kind"] for secret in result["secrets"]]
    assert "aws-access-key" in kinds
    for secret in result["secrets"]:
        assert "*" in secret["masked"]
        assert "AKIAABCDEFGHIJKLMNOP" not in secret["context"]


def test_no_scripts_is_not_an_error(server):
    result = js.js_scan([server + "/item?id=1"], 3.0)
    assert result["endpoints"] == []
