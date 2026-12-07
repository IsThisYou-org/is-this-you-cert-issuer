"""JSON DoH replies: a secure DS, and a lookup that does not complete."""

import base64

import dns.rdataclass
import dns.rdata
import dns.rdatatype
import pytest

from cert_issuer.doh import DohUnavailable, Insecure, fetch, query_url, require_secure_ds, require_secure_txt


def test_query_url_has_no_servers_and_no_trailing_dot():
    url = query_url("https://api.isthisyou.org/", "iana.org", "DS")
    assert url == "https://api.isthisyou.org?name=iana.org&type=DS&do=1"


def test_secure_ds_requires_ad_and_a_matching_answer():
    require_secure_ds(_ds("iana.org", ad=True), "iana.org")

    with pytest.raises(Insecure):
        require_secure_ds(_ds("iana.org", ad=False), "iana.org")

    with pytest.raises(Insecure):
        require_secure_ds({"Status": 0, "AD": True, "Answer": []}, "iana.org")

    with pytest.raises(Insecure):
        require_secure_ds({"Status": 3, "AD": True, "Answer": []}, "missing.example")

    with pytest.raises(DohUnavailable):
        require_secure_ds({"Status": 2, "AD": False, "Answer": []}, "iana.org")

    other = _ds("other.example", ad=True)
    with pytest.raises(Insecure):
        require_secure_ds(other, "iana.org")


def test_secure_txt_reads_wire_rdata():
    presentation = '"ES256" "AQID"'
    parsed = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, presentation)
    wire = base64.b64encode(parsed.to_wire()).decode("ascii")
    message = {
        "Status": 0,
        "AD": True,
        "Answer": [{
            "name": "key.signed.example.",
            "type": 16,
            "typename": "TXT",
            "rdata": wire,
        }],
    }
    found = require_secure_txt(message, "key.signed.example")
    assert found == [["ES256", "AQID"]]

    message["AD"] = False
    with pytest.raises(Insecure):
        require_secure_txt(message, "key.signed.example")


def test_fetch_maps_a_closed_port_to_unavailable():
    with pytest.raises(DohUnavailable):
        fetch("http://127.0.0.1:1", "iana.org", "DS", timeout=1)


def _ds(name: str, ad: bool) -> dict:
    return {
        "Status": 0,
        "AD": ad,
        "Answer": [{
            "name": name + ".",
            "type": 43,
            "typename": "DS",
            "data": "31589 8 2 AA",
        }],
    }
