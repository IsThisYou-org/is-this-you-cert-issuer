"""payload.domain syntax, punycode, and the canonical-form round-trip."""

import pytest

from cert_issuer.domain import DomainError, check_domain
from cert_issuer.issue import IssueError, issue_cert
from tests.helpers import claim, issued, settings, signed_ds

_NOW = 1_700_000_000


def test_plain_ascii_and_normal_idn():
    check_domain("example.com")
    check_domain("xn--bcher-kva.example")


def test_emoji_labels_are_accepted():
    check_domain("xn--qei")
    check_domain("xn--e28h")


def test_mixed_case_ace_is_accepted(tmp_path):
    check_domain("xn--Bcher-kva")
    cert, _job = issued(
        {"payload": claim(now=_NOW, domain="xn--Bcher-kva")},
        settings(tmp_path),
        now=_NOW,
        lookup=signed_ds,
    )
    assert cert["payload"]["domain"] == "xn--Bcher-kva"


def test_heart_with_variation_selector_is_not_canonical(tmp_path):
    with pytest.raises(DomainError) as caught:
        check_domain("xn--qei9934e")
    assert "canonical" in str(caught.value)

    with pytest.raises(IssueError) as issued:
        issue_cert(
            {"payload": claim(now=_NOW, domain="xn--qei9934e")},
            settings(tmp_path),
            now=_NOW,
            lookup=_fail_if_called,
        )
    assert issued.value.status == 400
    assert issued.value.error == "bad_domain"
    assert "canonical" in issued.value.message


def test_broken_ace_is_rejected(tmp_path):
    with pytest.raises(DomainError) as caught:
        check_domain("xn--zz")
    assert "decode" in str(caught.value)

    with pytest.raises(IssueError) as issued:
        issue_cert(
            {"payload": claim(now=_NOW, domain="xn--zz")},
            settings(tmp_path),
            now=_NOW,
            lookup=_fail_if_called,
        )
    assert issued.value.error == "bad_domain"


def test_raw_utf8_and_a_trailing_dot_are_rejected():
    with pytest.raises(DomainError) as caught:
        check_domain("bücher.example")
    assert "ASCII" in str(caught.value)

    with pytest.raises(DomainError) as caught:
        check_domain("example.com.")
    assert "dot" in str(caught.value)


def _fail_if_called(_name, _rrtype):
    raise AssertionError("lookup")
