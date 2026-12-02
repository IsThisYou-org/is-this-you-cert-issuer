"""RFC 8785 vectors. Expected bytes were checked against the JCS rules."""

import pytest

from cert_issuer.jcs import canonicalize


def test_object_key_order():
    assert canonicalize({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


def test_unicode_and_controls():
    value = {"\n": "lf", "\r": "cr", "\u00f6": "oe", "\u20ac": "euro", "1": "one"}
    assert canonicalize(value) == b'{"\\n":"lf","\\r":"cr","1":"one","\xc3\xb6":"oe","\xe2\x82\xac":"euro"}'


def test_utf16_order_puts_an_emoji_by_its_surrogate():
    # U+1F600 encodes as the surrogate pair D83D DE00, which sorts before U+FB33.
    value = {
        "\U0001f600": "emoji",
        "\u20ac": "euro",
        "\r": "cr",
        "\ufb33": "dalet",
        "1": "one",
        "\u0080": "control",
        "\u00f6": "oe",
    }
    text = canonicalize(value).decode("utf-8")
    keys = [
        text.index(piece) for piece in ('"\\r"', '"1"', '"\u0080"', '"\u00f6"', '"\u20ac"', '"\U0001f600"', '"\ufb33"')
    ]
    assert keys == sorted(keys)


def test_nested_and_literals():
    value = {"z": [1, True, False, None, "x"], "a": {"b": 2, "a": 1}}
    assert canonicalize(value) == b'{"a":{"a":1,"b":2},"z":[1,true,false,null,"x"]}'


def test_es6_numbers():
    value = {"n": [0, -0.0, 1, -1, 1.5, 4.50, 2e-3, 1e21, 1e-7, 333333333.33333329, 1e30]}
    expected = b'{"n":[0,0,1,-1,1.5,4.5,0.002,1e+21,1e-7,333333333.3333333,1e+30]}'
    assert canonicalize(value) == expected


def test_string_leaves_solidus_alone():
    assert canonicalize({"s": "a/b\\c\"d\n\u0001"}) == b'{"s":"a/b\\\\c\\"d\\n\\u0001"}'


def test_rejects_an_integer_outside_the_safe_range():
    with pytest.raises(ValueError):
        canonicalize({"n": 2**53})


def test_rejects_a_circular_object():
    value = []
    value.append(value)
    with pytest.raises(ValueError):
        canonicalize(value)
