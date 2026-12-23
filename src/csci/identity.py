"""Ed25519 identities: who submitted this, who computed this, which hub said so.

There are no accounts or passwords. A key pair *is* the identity, for volunteers, scientists and hubs alike.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from csci.canonical import tagged_bytes

IDENTITY_RE: Final = re.compile(r"\Aed25519:[0-9a-f]{64}\Z")


# Public keys of small order (the list libsodium refuses, sign bit cleared). For these, one fixed signature is valid for
# every message, so "signed by" would mean nothing.
_SMALL_ORDER_KEYS: Final = frozenset(
    bytes.fromhex(key)
    for key in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)


def is_identity(value: str) -> bool:
    """Whether ``value`` is a well-formed id whose signatures mean something."""
    if IDENTITY_RE.match(value) is None:
        return False
    return not _has_small_order(bytes.fromhex(value.removeprefix("ed25519:")))


def _has_small_order(point: bytes) -> bool:
    return bytes([*point[:31], point[31] & 0x7F]) in _SMALL_ORDER_KEYS


def public_key_bytes(identity: str) -> bytes:
    if not is_identity(identity):
        raise ValueError(f"not a usable ed25519 identity: {identity[:80]!r}")
    return bytes.fromhex(identity.removeprefix("ed25519:"))


def short_id(identity: str) -> str:
    """A short, human-friendly form for display only. Never use it for comparisons."""
    return identity.removeprefix("ed25519:")[:12]


def verify_bytes(identity: str, message: bytes, signature: bytes) -> bool:
    """Whether the holder of ``identity`` signed ``message``.

    The first half of a signature is a point as well. Nobody who signs properly ever gets one of small order. It takes a
    choice that also gives the private key away, and libraries disagree on whether such a signature is valid. What one
    verifier accepts and another one refuses must not get into a public log.
    """
    if len(signature) != 64 or _has_small_order(signature[:32]):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes(identity)).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def verify_object(identity: str, kind: str, value: Any, signature_b64: str) -> bool:
    """Check a base64 signature over a domain-separated canonical object.

    Several spellings of base64 mean the same bytes. Only the usual one is a signature here, or others who check the log
    would come to another conclusion.
    """
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return False
    if base64.b64encode(signature).decode("ascii") != signature_b64:
        return False
    return verify_bytes(identity, tagged_bytes(kind, value), signature)


@dataclass(frozen=True)
class Identity:
    """A private key and its public id. ``repr`` never shows the private key."""

    _key: Ed25519PrivateKey = field(repr=False)
    id: str

    @classmethod
    def generate(cls) -> Identity:
        return cls._wrap(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> Identity:
        """Deterministic identity from 32 bytes. For tests and simulations."""
        return cls._wrap(Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def _wrap(cls, key: Ed25519PrivateKey) -> Identity:
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return cls(key, "ed25519:" + raw.hex())

    @property
    def public_bytes(self) -> bytes:
        return public_key_bytes(self.id)

    def sign_bytes(self, message: bytes) -> bytes:
        return self._key.sign(message)

    def sign_object(self, kind: str, value: Any) -> str:
        return base64.b64encode(self.sign_bytes(tagged_bytes(kind, value))).decode("ascii")

    def save(self, path: Path) -> None:
        """Write the private key, readable by the current user only. Refuses to overwrite a key."""
        pem = self._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # O_EXCL: losing a key means losing an identity and its credit, so never clobber one.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(pem)
        except (
            BaseException
        ):  # the disk is full. What is there is no key, and would look like a damaged one from now on
            path.unlink()
            raise

    @classmethod
    def load(cls, path: Path) -> Identity:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} does not hold an Ed25519 private key")
        return cls._wrap(key)

    @classmethod
    def load_or_create(cls, path: Path) -> Identity:
        if not path.exists():
            identity = cls.generate()
            with contextlib.suppress(FileExistsError):  # another process was faster
                identity.save(path)
                return identity
        patience = time.monotonic() + 1
        while path.stat().st_size == 0 and time.monotonic() < patience:
            time.sleep(0.01)  # that process has not written it yet
        return cls.load(path)
