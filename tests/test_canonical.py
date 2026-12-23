from __future__ import annotations

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from csci.canonical import (
    MAX_SAFE_INTEGER,
    CanonicalError,
    canonical_json,
    digest_bytes,
    digest_hex,
    digest_object,
    parse_json,
    tagged_bytes,
)

json_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(-MAX_SAFE_INTEGER, MAX_SAFE_INTEGER)
    | st.text(st.characters(exclude_categories=["Cs"])),
    lambda inner: (
        st.lists(inner, max_size=4)
        | st.dictionaries(st.text(st.characters(max_codepoint=127), max_size=8), inner, max_size=4)
    ),
    max_leaves=20,
)


@given(json_values)
def test_round_trips_and_is_stable(value: object) -> None:
    encoded = canonical_json(value)
    assert parse_json(encoded) == value
    assert canonical_json(parse_json(encoded)) == encoded


def test_known_encoding() -> None:
    # RFC 8785 behaviour: sorted keys, no whitespace, minimal escapes, raw UTF-8.
    value = {"b": [1, True, None], "a": 'é\u0001"\\\n/', "": -0}
    assert canonical_json(value) == '{"":0,"a":"é\\u0001\\"\\\\\\n/","b":[1,true,null]}'.encode()


@pytest.mark.parametrize(
    "value",
    [1.0, float("nan"), MAX_SAFE_INTEGER + 1, b"bytes", {1: "x"}, {"é": 1}, "\ud800", {"x": {"y": 2.5}}, object()],
)
def test_rejects_ambiguous_values(value: object) -> None:
    with pytest.raises(CanonicalError):
        canonical_json(value)


@pytest.mark.parametrize(
    "text",
    ['{"a":1,"a":2}', "1.0", "1e3", "NaN", "Infinity", "-Infinity", "{", "", '{"x":[1.5]}', "[" * 100_000],
)
def test_strict_parser_rejects(text: str) -> None:
    with pytest.raises(CanonicalError):
        parse_json(text)


def test_nesting_is_bounded() -> None:
    value: object = 0
    for _ in range(100):
        value = [value]
    with pytest.raises(CanonicalError):
        canonical_json(value)


def test_domains_are_separated() -> None:
    assert digest_object("unit", {"a": 1}) != digest_object("outcome", {"a": 1})
    assert digest_object("unit", {"a": 1}) != digest_bytes(canonical_json({"a": 1}))
    assert tagged_bytes("unit", {}) == b"csci:unit:v1\n{}"


def test_digest_hex_validates() -> None:
    assert digest_hex(digest_bytes(b"")) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    for bad in [
        "",
        "sha256:",
        "sha256:" + "A" * 64,
        "md5:" + "0" * 32,
        "sha256:" + "0" * 64 + "\n",
        "../../etc/passwd",
    ]:
        with pytest.raises(ValueError, match="not a sha256 digest"):
            digest_hex(bad)


def test_python_float_formatting_is_never_involved() -> None:
    with pytest.raises(CanonicalError):
        canonical_json(json.loads("0.1"))
