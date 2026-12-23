from __future__ import annotations

import errno
import hashlib
import io
import os
import sys
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from csci.identity import _SMALL_ORDER_KEYS, Identity, is_identity, short_id, verify_bytes, verify_object


def test_sign_and_verify_objects() -> None:
    alice, mallory = Identity.generate(), Identity.generate()
    signature = alice.sign_object("attestation", {"n": 1})
    assert verify_object(alice.id, "attestation", {"n": 1}, signature)
    assert not verify_object(alice.id, "attestation", {"n": 2}, signature)
    assert not verify_object(alice.id, "request", {"n": 1}, signature), "signatures must not cross domains"
    assert not verify_object(mallory.id, "attestation", {"n": 1}, signature)


@pytest.mark.parametrize("signature", ["", "!!!", "AAAA", "é"])
def test_malformed_signatures_are_false_not_errors(signature: str) -> None:
    assert not verify_object(Identity.generate().id, "x", {}, signature)


def test_malformed_identities_never_verify() -> None:
    for bad in ["", "ed25519:", "ed25519:" + "0" * 63, "ed25519:" + "G" * 64, "rsa:" + "0" * 64]:
        assert not is_identity(bad)
        assert not verify_bytes(bad, b"", b"\0" * 64)


def test_signatures_on_which_libraries_disagree_are_refused() -> None:
    """Made with the nonce 0, which no library would use. OpenSSL and Go accept it, libsodium does not."""
    seed, message, order = b"s" * 32, b"message", 2**252 + 27742317777372353535851937790883648493
    signer = Identity.from_seed(seed)
    clamped = bytearray(hashlib.sha512(seed).digest()[:32])
    clamped[0] &= 248
    clamped[31] = clamped[31] & 127 | 64
    neutral = (1).to_bytes(32, "little")  # the point R that belongs to that nonce
    k = int.from_bytes(hashlib.sha512(neutral + signer.public_bytes + message).digest(), "little")
    odd = neutral + (k * int.from_bytes(clamped, "little") % order).to_bytes(32, "little")
    Ed25519PublicKey.from_public_bytes(signer.public_bytes).verify(odd, message)  # OpenSSL has no objections
    assert not verify_bytes(signer.id, message, odd)
    assert verify_bytes(signer.id, message, signer.sign_bytes(message))
    assert not verify_bytes(signer.id, message, signer.sign_bytes(message)[:-1])


def test_small_order_keys_are_refused() -> None:
    """With such a key one constant signature is valid for every message, so anybody could "sign" as that worker."""
    prime = 2**255 - 19
    d = -121665 * pow(121666, -1, prime) % prime

    def add(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
        (x1, y1), (x2, y2) = p, q
        k = d * x1 * x2 * y1 * y2
        return (
            (x1 * y2 + x2 * y1) * pow(1 + k, -1, prime) % prime,
            (y1 * y2 + x1 * x2) * pow(1 - k, -1, prime) % prime,
        )

    def x_for(y: int) -> int:
        square = (y * y - 1) * pow(d * y * y + 1, -1, prime) % prime
        root = pow(square, (prime + 3) // 8, prime)
        if root * root % prime != square:
            root = root * pow(2, (prime - 1) // 4, prime) % prime
        assert root * root % prime == square
        return root

    assert len(_SMALL_ORDER_KEYS) == 7
    for key in _SMALL_ORDER_KEYS:
        y = int.from_bytes(key, "little") % prime
        point = (x_for(y), y)
        for _ in range(3):  # multiply by the cofactor, 8
            point = add(point, point)
        assert point == (0, 1), "the refused keys really have small order"
        for sign in (0, 0x80):
            assert not is_identity("ed25519:" + (key[:31] + bytes([key[31] | sign])).hex())


def test_known_answer() -> None:
    # RFC 8032 test vector 1.
    identity = Identity.from_seed(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    assert identity.id == "ed25519:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert identity.sign_bytes(b"").hex().startswith("e5564300c360ac729086e2cc806e828a")
    assert short_id(identity.id) == "d75a980182b1"


def test_key_files(tmp_path: Path) -> None:
    path = tmp_path / "keys" / "identity.pem"
    created = Identity.load_or_create(path)
    assert Identity.load_or_create(path).id == created.id
    with pytest.raises(FileExistsError):
        Identity.generate().save(path)
    assert Identity.load(path).id == created.id, "a failed save must not damage the existing key"
    if sys.platform != "win32":
        assert os.stat(path).st_mode & 0o777 == 0o600  # noqa: PTH116


def test_two_commands_that_need_their_first_key_at_the_same_moment(tmp_path: Path) -> None:
    """The slower one found the file of the other before anything was in it, and took it for damaged."""
    path, key = tmp_path / "identity.pem", tmp_path / "written"
    Identity.generate().save(key)
    path.touch()
    other = threading.Timer(0.2, lambda: path.write_bytes(key.read_bytes()))
    other.start()
    assert Identity.load_or_create(path).id == Identity.load(key).id
    other.join()


def test_repr_does_not_leak_the_private_key() -> None:
    assert "PrivateKey" not in repr(Identity.generate())


def test_a_full_disk_leaves_no_broken_key_behind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """It blocked every later start: "restore it from a backup". There never was anything to restore."""

    class Full(io.FileIO):
        def write(self, _: object) -> int:
            raise OSError(errno.ENOSPC, "No space left on device")

    path = tmp_path / "identity.pem"
    with monkeypatch.context() as patch:
        patch.setattr(os, "fdopen", Full)
        with pytest.raises(OSError, match="No space left"):
            Identity.load_or_create(path)
    assert not path.exists()
    assert Identity.load_or_create(path).id == Identity.load_or_create(path).id
