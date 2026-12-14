"""Host patterns on permit and show_on, and DNS wildcard matching."""

import pytest

from cert_issuer.hosts import HostPatternError, check_host_pattern, host_matches, pattern_allows, show_on_allows
from cert_issuer.issue import IssueError
from tests.helpers import claim, issued, settings, signed_ds

_NOW = 1_700_000_000


def test_a_bare_name_matches_only_that_host():
    assert host_matches("example.com", "example.com")
    assert host_matches("example.com", "Example.COM")
    assert host_matches("example.com", "example.com:443")
    assert not host_matches("example.com", "www.example.com")
    assert not host_matches("example.com", "someexample.com")
    assert not host_matches("example.com", "example.com.")
    assert not host_matches("example.com", "example.com.:443")


def test_a_dns_wildcard_matches_names_below_the_parent():
    pattern = "*.example.com"
    assert host_matches(pattern, "www.example.com")
    assert host_matches(pattern, "abc.xyz.example.com")
    assert host_matches(pattern, "WWW.Example.COM:8443")
    assert not host_matches(pattern, "example.com")
    assert not host_matches(pattern, "example.com:443")
    assert not host_matches(pattern, "someexample.com")
    assert not host_matches(pattern, "example.com.")
    assert not host_matches(pattern, "www.example.com.")
    assert not host_matches(pattern, "notexample.com")
    assert not host_matches(pattern, ".example.com")
    assert not host_matches(pattern, "..example.com")


def test_a_missing_show_on_allows_any_site():
    assert show_on_allows(None, "anywhere.example")
    assert show_on_allows(None, "anywhere.example:443")
    assert show_on_allows(["example.com", "*.example.com"], "a.b.example.com")
    assert not show_on_allows(["example.com"], "other.example")
    assert not show_on_allows([], "example.com")
    assert pattern_allows(["*.example.com"], "www.example.com:443")
    assert not pattern_allows(None, "example.com")


def test_patterns_are_a_domain_or_a_wildcard_domain():
    check_host_pattern("example.com")
    check_host_pattern("*.example.com")
    check_host_pattern("xn--bcher-kva.example")
    check_host_pattern("*.xn--qei")
    for bad in ("*", "*.", "*example.com", "example.com.", "*.example.com.", "http://example.com", ""):
        with pytest.raises(HostPatternError):
            check_host_pattern(bad)


def test_the_issuer_keeps_a_valid_list_and_names_a_bad_entry(tmp_path):
    kept = claim(now=_NOW, permit=["ebay.com", "*.ebay.com"], show_on=["shop.example"])
    cert, _job = issued({"payload": kept}, settings(tmp_path), now=_NOW, lookup=signed_ds)
    assert cert["payload"]["permit"] == ["ebay.com", "*.ebay.com"]
    assert cert["payload"]["show_on"] == ["shop.example"]
    assert cert["payload"]["permit"][1] == "*.ebay.com"

    omitted = claim(now=_NOW)
    del omitted["permit"]
    plain, _job = issued({"payload": omitted}, settings(tmp_path), now=_NOW, lookup=signed_ds)
    assert "permit" not in plain["payload"]
    assert "show_on" not in plain["payload"]

    for field, entry in (
        ("permit", "*"),
        ("permit", "example.com."),
        ("permit", "*.example.com."),
        ("show_on", "not a host"),
        ("show_on", "*."),
    ):
        with pytest.raises(IssueError) as caught:
            issued(
                {"payload": claim(now=_NOW, **{field: ["ebay.com", entry]})},
                settings(tmp_path),
                now=_NOW,
                lookup=signed_ds,
            )
        assert caught.value.status == 400
        assert caught.value.error == "bad_request"
        assert f'payload.{field} entry "{entry}"' in caught.value.message

    bare = claim(now=_NOW, cert=[], show_on=["example.com"])
    del bare["permit"]
    with pytest.raises(IssueError) as caught:
        issued({"payload": bare}, settings(tmp_path), now=_NOW, lookup=signed_ds)
    assert caught.value.error == "show_on_without_certs"
    assert "payload.show_on" in caught.value.message
