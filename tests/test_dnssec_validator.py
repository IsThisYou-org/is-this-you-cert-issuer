"""DNSSEC walks for ICANN and Handshake anchors.

The signed material is generated here. Nothing is copied from a live zone.
Keys use algorithm 13 (ECDSAP256SHA256) unless a test asks for algorithm
14 (ECDSAP384SHA384). One chain uses both.
"""

import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import dns.dnssec
import dns.name
import dns.rrset

from dnssec_validator import (
    BadSignature,
    DohClient,
    DsMismatch,
    DsNotAuthenticated,
    ExpiredSignature,
    LookupError,
    LookupRR,
    LookupResponse,
    TldMissingAtRoot,
    WalkSettings,
    authenticate_parent,
)


def generate_key(flags: int, algorithm: int = 13):
    if algorithm == 13:
        curve, dns_alg = ec.SECP256R1(), dns.dnssec.ECDSAP256SHA256
    elif algorithm == 14:
        curve, dns_alg = ec.SECP384R1(), dns.dnssec.ECDSAP384SHA384
    else:
        raise AssertionError(algorithm)
    private = ec.generate_private_key(curve)
    dnskey = dns.dnssec.make_dnskey(private.public_key(), dns_alg, flags=flags)
    return private, dnskey


def sign_rrset(rrset, private, dnskey, signer, inception: int, expiration: int):
    return dns.dnssec.sign(
        rrset,
        private,
        signer=signer,
        dnskey=dnskey,
        inception=int(inception),
        expiration=int(expiration),
    )


ROOT_SERVER = "a.root-servers.net."
TLD_NS = "ns1.hnstld."


def _items(rrset, sigset=None):
    rows = []
    for item in (rrset, sigset):
        if item is None:
            continue
        rdtype = dns.rdatatype.to_text(item.rdtype)
        rows.extend(
            LookupRR(
                name=item.name.to_text(), rdtype=rdtype, ttl=int(item.ttl), data=rdata.to_text(), wire=rdata.to_wire())
            for rdata in item)
    return rows


def _signed(rrset, private, dnskey, signer, inception, expiration):
    sig = sign_rrset(rrset, private, dnskey, signer, inception, expiration)
    return rrset, dns.rrset.from_rdata(rrset.name, rrset.ttl, sig)


class Api:

    def __init__(self, table):
        self.table = table
        self.calls = []

    def query(self, name, rdtype, *, server=None, servers=None, rd=0, do=1, cd=None, tcp=False):
        self.calls.append({
            "name": name,
            "type": rdtype,
            "server": server,
            "servers": list(servers) if servers else None,
            "rd": rd,
            "do": do,
            "tcp": tcp,
        })
        key = (name, rdtype, tuple(servers) if servers else None)
        return self.table.get(key, LookupResponse(status=2))


def _chain(now, *, mode, fault, algorithm=13, root_algorithm=None):
    """Return ``(api, anchors, apex)`` for ``mode`` and ``fault``.

    ``algorithm`` is the TLD and child DNSKEY algorithm. ``root_algorithm``
    defaults to the same value.
    """

    root_alg = algorithm if root_algorithm is None else root_algorithm
    root = dns.name.root
    tld = dns.name.from_text("hnstld.")
    apex = dns.name.from_text("example.hnstld.")
    inception, expiration = now - 120, now + 10 * 86400
    root_ksk_priv, root_ksk = generate_key(257, root_alg)
    root_zsk_priv, root_zsk = generate_key(256, root_alg)
    tld_ksk_priv, tld_ksk = generate_key(257, algorithm)
    tld_zsk_priv, tld_zsk = generate_key(256, algorithm)
    child_ksk_priv, child_ksk = generate_key(257, algorithm)

    def signed(rrset, private, dnskey, signer, window=None):
        start, end = window or (inception, expiration)
        return _signed(rrset, private, dnskey, signer, start, end)

    def answer(rrset, sigset):
        return LookupResponse(status=0, answer=_items(rrset, sigset))

    root_dnskey = dns.rrset.from_rdata(root, 300, root_ksk, root_zsk)
    root_ns = dns.rrset.from_text(root, 300, "IN", "NS", ROOT_SERVER)
    tld_dnskey = dns.rrset.from_rdata(tld, 300, tld_ksk, tld_zsk)
    tld_ns = dns.rrset.from_text(tld, 300, "IN", "NS", TLD_NS)
    tld_ds = dns.rrset.from_rdata(tld, 300, dns.dnssec.make_ds(tld, tld_ksk, "SHA256"))
    child_ds = dns.rrset.from_rdata(apex, 300, dns.dnssec.make_ds(apex, child_ksk, "SHA256"))
    child_ns = dns.rrset.from_text(apex, 300, "IN", "NS", "ns1.outside.example.")

    if fault == "mismatch":
        _priv, other = generate_key(257, algorithm)
        tld_dnskey = dns.rrset.from_rdata(tld, 300, other, tld_zsk)
        tld_ksk_priv, tld_ksk = generate_key(257, algorithm)
    if fault == "bad-signature":
        _priv, other = generate_key(256, algorithm)
        child_signed = signed(child_ds, _priv, other, tld)
    elif fault == "expired":
        child_signed = signed(child_ds, tld_zsk_priv, tld_zsk, tld, (now - 86400, now - 60))
    else:
        child_signed = signed(child_ds, tld_zsk_priv, tld_zsk, tld)

    root_key_rr, root_key_sig = signed(root_dnskey, root_ksk_priv, root_ksk, root)
    root_ns_rr, root_ns_sig = signed(root_ns, root_zsk_priv, root_zsk, root)
    tld_ds_rr, tld_ds_sig = signed(tld_ds, root_zsk_priv, root_zsk, root)
    tld_key_rr, tld_key_sig = signed(tld_dnskey, tld_ksk_priv, tld_ksk, tld)
    tld_ns_rr, tld_ns_sig = signed(tld_ns, tld_zsk_priv, tld_zsk, tld)
    nsec = dns.rrset.from_text("h.", 300, "IN", "NSEC", "i. NS SOA RRSIG NSEC DNSKEY")
    nsec_rr, nsec_sig = signed(nsec, root_zsk_priv, root_zsk, root)
    denial = LookupResponse(status=3, authority=_items(nsec_rr, nsec_sig))

    root_pair = (ROOT_SERVER, )
    tld_pair = (TLD_NS, )
    table = {
        (".", "NS", None): LookupResponse(status=0, answer=_items(root_ns)),
        (".", "DNSKEY", root_pair): answer(root_key_rr, root_key_sig),
        (".", "NS", root_pair): answer(root_ns_rr, root_ns_sig),
        ("hnstld.", "DNSKEY", tld_pair): answer(tld_key_rr, tld_key_sig),
        ("hnstld.", "NS", tld_pair): answer(tld_ns_rr, tld_ns_sig),
        ("example.hnstld.", "NS", tld_pair): LookupResponse(status=0, authority=_items(child_ns)),
    }
    if fault == "nxdomain" or mode == "handshake":
        table[("hnstld.", "DS", root_pair)] = denial
        table[("hnstld.", "NS", root_pair)] = denial
    else:
        table[("hnstld.", "DS", root_pair)] = answer(tld_ds_rr, tld_ds_sig)
        table[("hnstld.", "NS", root_pair)] = LookupResponse(status=0, authority=_items(tld_ns))
    if fault == "nxdomain":
        table[("hnstld.", "DS", None)] = LookupResponse(status=3)
        table[("hnstld.", "NS", None)] = LookupResponse(status=3)
    elif mode == "handshake":
        table[("hnstld.", "DS", None)] = LookupResponse(status=0, answer=_items(tld_ds), responder="192.0.2.8")
        table[("hnstld.", "NS", None)] = LookupResponse(status=0, answer=_items(tld_ns))
    if fault == "no-ds":
        table[("example.hnstld.", "DS", tld_pair)] = LookupResponse(status=0)
    else:
        table[("example.hnstld.", "DS", tld_pair)] = answer(*child_signed)
    del child_ksk_priv
    return Api(table), [dns.dnssec.make_ds(root, root_ksk, "SHA256")], apex


def _settings(now, anchors):
    return WalkSettings(trust_anchors=anchors, clock=lambda: now)


@pytest.mark.parametrize("mode", ["icann", "handshake"])
def test_algorithm_14_chain(mode):
    now = time.time()
    api, anchors, apex = _chain(now, mode=mode, fault=None, algorithm=14)
    delegation = authenticate_parent(api, _settings(now, anchors), apex)
    assert int(delegation.ds_rrset[0].algorithm) == 14


def test_algorithm_14_child_under_an_algorithm_13_root():
    now = time.time()
    api, anchors, apex = _chain(now, mode="icann", fault=None, algorithm=14, root_algorithm=13)
    delegation = authenticate_parent(api, _settings(now, anchors), apex)
    assert int(anchors[0].algorithm) == 13
    assert int(delegation.ds_rrset[0].algorithm) == 14


@pytest.mark.parametrize("mode", ["icann", "handshake"])
def test_valid_chain(mode):
    now = time.time()
    api, anchors, apex = _chain(now, mode=mode, fault=None)
    delegation = authenticate_parent(api, _settings(now, anchors), apex)
    assert delegation.parent_zone == dns.name.from_text("hnstld.")
    assert [name.to_text() for name in delegation.ns_names] == ["ns1.outside.example."]
    assert all(call["rd"] == 0 and call["do"] == 1 for call in api.calls)


@pytest.mark.parametrize("mode", ["icann", "handshake"])
def test_no_ds_at_the_parent(mode):
    now = time.time()
    api, anchors, apex = _chain(now, mode=mode, fault="no-ds")
    with pytest.raises(DsNotAuthenticated) as raised:
        authenticate_parent(api, _settings(now, anchors), apex)
    assert raised.value.error == "parent_chain_invalid"
    assert "not authenticated" in raised.value.message


@pytest.mark.parametrize("mode", ["icann", "handshake"])
def test_bad_signature(mode):
    now = time.time()
    api, anchors, apex = _chain(now, mode=mode, fault="bad-signature")
    with pytest.raises(BadSignature) as raised:
        authenticate_parent(api, _settings(now, anchors), apex)
    assert raised.value.error == "parent_chain_invalid"
    assert "signature did not validate" in raised.value.message


@pytest.mark.parametrize("mode", ["icann", "handshake"])
def test_expired_signature(mode):
    now = time.time()
    api, anchors, apex = _chain(now, mode=mode, fault="expired")
    with pytest.raises(ExpiredSignature) as raised:
        authenticate_parent(api, _settings(now, anchors), apex)
    assert raised.value.error == "parent_chain_invalid"


@pytest.mark.parametrize("mode", ["icann", "handshake"])
def test_nxdomain_at_the_root(mode):
    now = time.time()
    api, anchors, apex = _chain(now, mode=mode, fault="nxdomain")
    with pytest.raises(TldMissingAtRoot) as raised:
        authenticate_parent(api, _settings(now, anchors), apex)
    assert raised.value.error == "parent_ds_missing"
    assert raised.value.message == "hnstld. does not exist under ."


@pytest.mark.parametrize("mode", ["icann", "handshake"])
def test_ds_dnskey_mismatch(mode):
    now = time.time()
    api, anchors, apex = _chain(now, mode=mode, fault="mismatch")
    with pytest.raises(DsMismatch) as raised:
        authenticate_parent(api, _settings(now, anchors), apex)
    assert raised.value.error == "parent_chain_invalid"
    assert "does not match" in raised.value.message


def test_doh_read_timeout_is_a_lookup_error(monkeypatch):

    def timed_out(*_args, **_kwargs):
        raise TimeoutError("timed out")

    monkeypatch.setattr("dnssec_validator.urllib.request.urlopen", timed_out)
    with pytest.raises(LookupError):
        DohClient("https://api.example").query("example.com", "DS")
