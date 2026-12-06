"""Takeover: a CNAME alone is never a finding, the page has to agree."""
from reconkit.takeover import check_takeover, match_body, match_service


class FakeHost:
    def __init__(self, name="unclaimed.example", alive=True, scheme="http"):
        self.name = name
        self.alive = alive
        self.scheme = scheme


def test_cname_maps_to_a_service():
    assert match_service("someone.github.io") == "GitHub Pages"
    assert match_service("app.herokuapp.com") == "Heroku"
    assert match_service("bucket.s3.amazonaws.com") == "Amazon S3"
    assert match_service("shop.myshopify.com") == "Shopify"
    assert match_service("plain.example.com") is None


def test_service_does_not_match_an_unrelated_name():
    assert match_service("github.com.example.org") is None
    assert match_service("") is None


def test_body_signature_must_belong_to_that_service():
    assert match_body("GitHub Pages", "<h1>There isn't a GitHub Pages site here.</h1>")
    assert match_body("Heroku", "No such app") == "no such app"
    assert match_body("Heroku", "There isn't a GitHub Pages site here") == ""
    assert match_body("GitHub Pages", "welcome to my blog") == ""


def test_a_live_page_behind_a_cname_is_not_a_takeover(server):
    """The fixture answers 200 with its own content, so nothing is reported."""
    found, note = check_takeover([FakeHost(name="127.0.0.1", scheme="http")], 3.0)
    assert found == []
    assert note == "" or "not an unclaimed" in note


def test_dead_hosts_are_skipped():
    found, _note = check_takeover([FakeHost(alive=False)], 1.0)
    assert found == []
