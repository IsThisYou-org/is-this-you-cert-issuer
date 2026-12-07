"""NOTIFY and ALLOW_TRANSFER parsing, and the Knot config they produce."""

import pytest

from cert_issuer.config import ConfigError, Settings
from cert_issuer.knotsetup import _config
from cert_issuer.transfer import parse_allow_transfer, parse_notify
from tests.helpers import settings


def test_notify_addresses():
    found = parse_notify("192.0.2.10, 192.0.2.11:5353 [2001:db8::5]:5353 2001:db8::6.5353 2001:db8::7")
    assert [(item.ip, item.port) for item in found] == [
        ("192.0.2.10", 53),
        ("192.0.2.11", 5353),
        ("2001:db8::5", 5353),
        ("2001:db8::6", 5353),
        ("2001:db8::7", 53),
    ]
    assert found[0].knot_address() == "192.0.2.10@53"
    assert found[2].knot_address() == "2001:db8::5@5353"
    assert parse_notify("") == ()
    assert parse_notify("  ,  ") == ()


def test_notify_rejects_bad_tokens():
    for bad in (
            "192.0.2.1.",
            "2001:db8::5.",
            "192.0.2.1:0",
            "192.0.2.1:65536",
            "192.0.2.1:not",
            "not-an-ip",
            "192.0.2.0/24",
            "192.0.2.1.53",
            "[192.0.2.1]:53",
            "[2001:db8::5]",
            "[2001:db8::5]:0",
    ):
        with pytest.raises(ConfigError):
            parse_notify(bad)


def test_allow_transfer_addresses():
    assert parse_allow_transfer("192.0.2.10, 2001:db8::5 10.0.0.0/8") == (
        "192.0.2.10",
        "2001:db8::5",
        "10.0.0.0/8",
    )
    assert parse_allow_transfer("") == ()


def test_allow_transfer_rejects_ports_and_dots():
    for bad in (
            "192.0.2.10:53",
            "[2001:db8::5]:53",
            "2001:db8::5.5353",
            "192.0.2.10.",
            "10.0.0.1/8",
            "not-an-ip",
    ):
        with pytest.raises(ConfigError):
            parse_allow_transfer(bad)


def test_knot_config_without_transfers_has_no_notify(tmp_path):
    text = _config(settings(tmp_path), "c2VjcmV0")
    assert "action: transfer" not in text
    assert "notify:" not in text
    assert "action: update" in text
    assert 'key: "ity-update."' in text


def test_knot_config_notifies_and_allows_transfer(tmp_path):
    cfg = settings(
        tmp_path,
        notify=parse_notify("192.0.2.10:5353, 2001:db8::5"),
        allow_transfer=parse_allow_transfer("10.1.0.0/24, 192.0.2.10"),
    )
    text = _config(cfg, "c2VjcmV0")
    assert 'address: "192.0.2.10@5353"' in text
    assert 'address: "2001:db8::5@53"' in text
    assert "id: notify0" in text
    assert "id: notify1" in text
    assert "notify: [ notify0, notify1 ]" in text
    assert "action: transfer" in text
    assert '"192.0.2.10"' in text
    assert '"2001:db8::5"' in text
    assert '"10.1.0.0/24"' in text
    assert text.count('"192.0.2.10"') == 1
    assert "acl: [ localhost_update, transfer ]" in text
    assert "action: update" in text


def test_load_reads_notify_and_allow(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "issuer: example.com\nnotify:\n  - 192.0.2.9:5353\nallow_transfer:\n  - 10.2.0.0/16\n",
        encoding="utf-8",
    )
    loaded = Settings.load(path)
    assert loaded.notify[0].knot_address() == "192.0.2.9@5353"
    assert loaded.allow_transfer == ("10.2.0.0/16", )

    path.write_text("issuer: example.com\nallow_transfer:\n  - 192.0.2.9:53\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        Settings.load(path)
