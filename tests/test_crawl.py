"""Crawling: how far the link discovery goes and where it starts."""
from reconkit.checks import CRAWL_MAX_DEPTH, discover_urls


def test_depth_one_keeps_the_old_behaviour(server):
    urls = discover_urls([server + "/a"], 3.0)
    assert server + "/a" in urls
    assert server + "/b" in urls
    assert server + "/c" not in urls


def test_depth_two_follows_the_second_hop(server):
    urls = discover_urls([server + "/a"], 3.0, max_urls=20, depth=2)
    assert server + "/b" in urls
    assert server + "/c" in urls


def test_depth_is_capped(server):
    urls = discover_urls([server + "/a"], 3.0, max_urls=20, depth=99)
    assert len(urls) == len(set(urls))
    assert CRAWL_MAX_DEPTH == 3


def test_only_same_host_links_are_kept(server):
    urls = discover_urls([server + "/a"], 3.0, max_urls=20, depth=2)
    assert not any("other.example" in url for url in urls)


def test_max_urls_is_respected(server):
    urls = discover_urls([server + "/a"], 3.0, max_urls=2, depth=2)
    assert len(urls) == 2


def test_seed_url_can_start_the_crawl_deeper(server):
    from reconkit.cli import _crawl_seeds

    seeds = _crawl_seeds([server + "/b"], [server + "/"])
    assert seeds == [server + "/b"]
    urls = discover_urls(seeds, 3.0, max_urls=20, depth=2)
    assert server + "/c" in urls


def test_seed_url_on_another_host_is_dropped(server):
    from reconkit.cli import _crawl_seeds

    assert _crawl_seeds(["http://other.example/x"], [server + "/"]) == []
