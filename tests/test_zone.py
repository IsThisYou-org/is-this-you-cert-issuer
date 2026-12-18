"""Nameservers for a zone file that does not exist yet."""

import pytest

from cert_issuer.config import (
    SOA_EXPIRE,
    SOA_MINIMUM,
    SOA_REFRESH,
    SOA_RETRY,
    SOA_TTL,
    ConfigError,
    Settings,
)
from cert_issuer.knotsetup import ensure_zone
from cert_issuer.zone import soa_text, zone_file
from tests.helpers import settings


def test_zone_file_uses_each_nameserver_and_no_glue():
    names = ("ns1.example.net", "ns2.example.net")
    text = zone_file("iss1.example.com", names)
    soa = (f"iss1.example.com. {SOA_TTL} IN SOA ns1.example.net. "
           f"hostmaster.iss1.example.com. 1 {SOA_REFRESH} {SOA_RETRY} {SOA_EXPIRE} {SOA_MINIMUM}")
    assert text == (f"{soa}\n"
                    f"iss1.example.com. {SOA_TTL} IN NS ns1.example.net.\n"
                    f"iss1.example.com. {SOA_TTL} IN NS ns2.example.net.\n")
    assert "127.0.0.1" not in text
    assert " IN A " not in text


def test_one_nameserver_is_the_soa_primary():
    text = zone_file("example.com", ["ns.example.net"])
    assert text.startswith("example.com. 300 IN SOA ns.example.net. hostmaster.example.com. 1 ")
    assert text.count(" IN NS ") == 1
    assert "ns.example.net." in text


def test_spool_soa_text_is_unchanged_when_no_primary_is_given():
    assert soa_text("iss1.example.com", 5).startswith("ns1.iss1.example.com. hostmaster.iss1.example.com. 5 ")


def test_missing_nameservers_is_required_only_to_create_the_zone(tmp_path):
    bare = Settings.load(_config(tmp_path, "issuer: example.com\n"))
    assert bare.nameservers == ()
    empty = Settings.load(_config(tmp_path, "issuer: example.com\nnameservers: []\n"))
    assert empty.nameservers == ()
    null = Settings.load(_config(tmp_path, "issuer: example.com\nnameservers:\n"))
    assert null.nameservers == ()

    cfg = settings(tmp_path)
    with pytest.raises(ConfigError) as caught:
        ensure_zone(cfg)
    assert str(caught.value) == "nameservers is required to create the zone"
    assert not cfg.zone_file.exists()

    with pytest.raises(ConfigError) as caught:
        zone_file(cfg.zone, ())
    assert str(caught.value) == "nameservers is required to create the zone"


def test_existing_zone_is_left_alone(tmp_path):
    original = ("iss1.example.com. 300 IN SOA ns1.iss1.example.com. "
                "hostmaster.iss1.example.com. 9 1 1 1 1\n"
                "iss1.example.com. 300 IN NS ns1.iss1.example.com.\n"
                "ns1.iss1.example.com. 300 IN A 127.0.0.1\n")
    cfg = settings(tmp_path)
    cfg.zone_dir.mkdir(parents=True)
    cfg.zone_file.write_text(original, encoding="utf-8")
    ensure_zone(cfg)
    assert cfg.zone_file.read_text(encoding="utf-8") == original

    other = settings(tmp_path, nameservers=("ns1.example.net", "ns2.example.net"))
    ensure_zone(other)
    assert other.zone_file.read_text(encoding="utf-8") == original


def test_create_writes_the_configured_nameservers(tmp_path):
    cfg = settings(tmp_path, nameservers=("ns1.example.net", "ns2.example.org"))
    ensure_zone(cfg)
    assert cfg.zone_file.read_text(encoding="utf-8") == zone_file(cfg.zone, cfg.nameservers)
    ensure_zone(cfg)
    assert cfg.zone_file.read_text(encoding="utf-8") == zone_file(cfg.zone, cfg.nameservers)


def test_load_accepts_names_outside_the_zone_and_drops_one_trailing_dot(tmp_path):
    loaded = Settings.load(
        _config(
            tmp_path,
            "issuer: example.com\n"
            "server_id: iss1\n"
            "nameservers:\n"
            "  - ns1.example.net.\n"
            "  - '  ns2.example.org.  '\n",
        ))
    assert loaded.nameservers == ("ns1.example.net", "ns2.example.org")

    parent = Settings.load(
        _config(
            tmp_path,
            "issuer: example.com\n"
            "server_id: a.iss1\n"
            "nameservers:\n"
            "  - iss1.example.com\n"
            "  - example.com\n",
        ))
    assert parent.nameservers == ("iss1.example.com", "example.com")

    sibling = Settings.load(
        _config(
            tmp_path,
            "issuer: example.com\n"
            "server_id: iss1\n"
            "nameservers:\n"
            "  - notiss1.example.com\n",
        ))
    assert sibling.nameservers == ("notiss1.example.com", )


def test_nameservers_errors_name_the_bad_value(tmp_path):
    zone = "issuer: example.com\nserver_id: iss1\n"
    cases = {
        "nameservers: ns1.example.net.\n":
        "nameservers value ns1.example.net is not a list of host names",
        "nameservers: 4\n":
        "nameservers value 4 is not a list of host names",
        "nameservers: '.'\n":
        "nameservers value is not a list of host names",
        "nameservers:\n  - ''\n":
        "nameservers has an empty entry",
        "nameservers:\n  - ' '\n":
        "nameservers has an empty entry",
        "nameservers:\n  - '.'\n":
        "nameservers has an empty entry",
        "nameservers:\n  - '..'\n":
        "nameservers has an empty entry",
        "nameservers:\n  - \n":
        "nameservers has an empty entry",
        "nameservers:\n  - 4\n":
        "nameservers entry 4 is not a valid host name",
        "nameservers:\n  - NS1.Example.NET.\n":
        "nameservers entry NS1.Example.NET must be lowercase",
        "nameservers:\n  - bad_name.example\n":
        "nameservers entry bad_name.example must be letters, digits, and hyphens",
        "nameservers:\n  - -bad.example\n":
        "nameservers entry -bad.example has a label that starts or ends with a hyphen",
        "nameservers:\n  - bad..example\n":
        "nameservers entry bad..example has an empty or over-long label",
        "nameservers:\n  - ns1.example.net..\n":
        "nameservers entry ns1.example.net is not a valid host name",
        "nameservers:\n  - iss1.example.com.\n":
        "nameservers entry iss1.example.com is the zone itself",
        "nameservers:\n  - ns.iss1.example.com.\n":
        "nameservers entry ns.iss1.example.com is under the zone",
        "nameservers:\n  - ns1.example.net\n  - ns1.example.net.\n":
        "nameservers entry ns1.example.net is listed more than once",
    }
    for body, message in cases.items():
        with pytest.raises(ConfigError) as caught:
            Settings.load(_config(tmp_path, zone + body))
        assert str(caught.value) == message

    long_name = "a" * 50 + "." + "b" * 50 + "." + "c" * 50 + "." + "d" * 50 + "." + "e" * 50
    assert len(long_name) > 253
    with pytest.raises(ConfigError) as caught:
        Settings.load(_config(tmp_path, zone + "nameservers:\n  - " + long_name + "\n"))
    assert str(caught.value) == f"nameservers entry {long_name} must be a DNS name"

    issuer_zone = Settings.load(_config(tmp_path, "issuer: example.com\nnameservers:\n  - ns.example.net\n"))
    assert issuer_zone.zone == "example.com"
    assert issuer_zone.nameservers == ("ns.example.net", )
    with pytest.raises(ConfigError) as caught:
        Settings.load(_config(tmp_path, "issuer: example.com\nnameservers:\n  - example.com\n"))
    assert str(caught.value) == "nameservers entry example.com is the zone itself"
    with pytest.raises(ConfigError) as caught:
        Settings.load(_config(tmp_path, "issuer: example.com\nnameservers:\n  - ns.example.com.\n"))
    assert str(caught.value) == "nameservers entry ns.example.com is under the zone"


def _config(tmp_path, text: str):
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path
