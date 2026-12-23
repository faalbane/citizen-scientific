"""Canonical JSON and content digests.

Every hash and signature in csci is computed over *canonical* bytes, so two independent implementations
that agree on the data agree on the digest. The format is a strict subset of RFC 8785 (JSON
Canonicalization Scheme): objects with ASCII string keys, arrays, strings, integers, booleans and null.

Floating-point numbers are rejected rather than formatted. Shortest-round-trip float printing is the
classic way for two "canonical" encoders to disagree, and nothing in the protocol needs a float.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

DIGEST_RE: Final = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
MAX_SAFE_INTEGER: Final = 2**53 - 1
MAX_DEPTH: Final = 64


class CanonicalError(ValueError):
    """The value cannot be represented in canonical JSON."""


def _check(value: Any, path: str, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise CanonicalError(f"{path}: nested deeper than {MAX_DEPTH} levels")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalError(f"{path}: integer {value} is outside the interoperable range ±(2^53-1)")
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalError(f"{path}: string contains a lone surrogate") from exc
        return
    if isinstance(value, float):
        raise CanonicalError(f"{path}: floats are not allowed; use an integer or a decimal string")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise CanonicalError(f"{path}: object keys must be ASCII strings, got {key!r}")
            _check(item, f"{path}.{key}", depth + 1)
        return
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        for index, item in enumerate(value):
            _check(item, f"{path}[{index}]", depth + 1)
        return
    raise CanonicalError(f"{path}: {type(value).__name__} is not representable in canonical JSON")


def canonical_json(value: Any) -> bytes:
    """Encode ``value`` as canonical JSON bytes, or raise :class:`CanonicalError`."""
    _check(value, "$", 0)
    # With ASCII keys, Python's code-point sort equals RFC 8785's UTF-16 code-unit sort, and Python's
    # string escaping (ensure_ascii=False) equals ECMAScript's JSON.stringify.
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return text.encode("utf-8")


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalError(f"duplicate object key {key!r}")
        result[key] = value
    return result


def _reject_number(literal: str) -> Any:
    raise CanonicalError(f"number {literal!r} is not allowed; use an integer or a decimal string")


def parse_json(data: bytes | str) -> Any:
    """Parse JSON strictly: no duplicate keys, no floats, no NaN/Infinity.

    Duplicate keys matter for security: two parsers that keep different duplicates would see two different
    documents behind one signature.
    """
    try:
        return json.loads(
            data,
            object_pairs_hook=_reject_duplicates,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except CanonicalError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CanonicalError(f"invalid JSON: {exc}") from exc


def tagged_bytes(kind: str, value: Any) -> bytes:
    """Canonical bytes with a domain-separation prefix.

    The prefix makes it impossible to replay a hash or signature made for one kind of object (say, a
    request) as if it had been made for another (say, an attestation).
    """
    return b"csci:" + kind.encode("ascii") + b":v1\n" + canonical_json(value)


def digest_bytes(data: bytes) -> str:
    """Digest of a raw blob."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def digest_object(kind: str, value: Any) -> str:
    """Digest of a structured object, domain-separated by ``kind``."""
    return digest_bytes(tagged_bytes(kind, value))


def is_digest(value: str) -> bool:
    return DIGEST_RE.match(value) is not None


def digest_hex(digest: str) -> str:
    """The bare hex part of a digest string, after validating it."""
    if not is_digest(digest):
        raise ValueError(f"not a sha256 digest: {digest[:80]!r}")
    return digest.removeprefix("sha256:")
