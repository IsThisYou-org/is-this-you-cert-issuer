"""4x8 ids, checked against the reference vector."""

from cert_issuer.names import decode, fnv1a32, generate, verify

# name/README.md in IsThisYou-org/is-this-you-reference.
_SAMPLE = "dnrhrpr7-kbqkcpr7-eng1pffx-7atwre7z"
_SERVER = "iss1.example.com"
_STAMP = 1796054400
_HASH = 0xB26B4656


def test_fnv_vector():
    assert fnv1a32(_SERVER) == _HASH
    assert fnv1a32("") == 2166136261


def test_decode_vector():
    assert decode(_SAMPLE) == (_STAMP, _HASH)


def test_verify_vector():
    assert verify(_SAMPLE, _SERVER, _STAMP)
    assert not verify(_SAMPLE, _SERVER, _STAMP + 1)
    assert not verify(_SAMPLE, "other.example.com", _STAMP)
    assert not verify(_SAMPLE, "Iss1.example.com", _STAMP)
    assert not verify(_SAMPLE, _SERVER + ".", _STAMP)
    assert not verify("not-an-id", _SERVER, _STAMP)


def test_generate_round_trip():
    for stamp in (0, 1, _STAMP, 0xFFFFFFFF):
        name = generate(_SERVER, stamp)
        assert len(name) == 35
        assert name[8] == "-" and name[17] == "-" and name[26] == "-"
        assert decode(name) == (stamp, _HASH)
        assert verify(name, _SERVER, stamp)


def test_two_draws_differ_and_both_verify():
    names = [generate(_SERVER, _STAMP) for _index in range(4)]
    assert len(set(names)) > 1
    for name in names:
        assert verify(name, _SERVER, _STAMP)


def test_generate_rejects_a_bad_server_id():
    for bad in ("Iss1.example.com", "iss1.example.com."):
        try:
            generate(bad, _STAMP)
        except ValueError:
            continue
        raise AssertionError(bad)
