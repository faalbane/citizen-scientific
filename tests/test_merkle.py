from __future__ import annotations

import hashlib

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from csci.merkle import (
    EMPTY_ROOT,
    MemoryTree,
    consistency_proof,
    inclusion_proof,
    leaf_hash,
    node_hash,
    parents,
    verify_consistency,
    verify_inclusion,
)


def naive_root(leaves: list[bytes]) -> bytes:
    """RFC 6962 §2.1, transcribed literally."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaf_hash(leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return node_hash(naive_root(leaves[:k]), naive_root(leaves[k:]))


def tree(count: int) -> MemoryTree:
    log = MemoryTree()
    for index in range(count):
        log.append(b"entry %d" % index)
    return log


# The reference inputs and roots used by Certificate Transparency implementations.
CT_INPUTS = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"]
CT_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


def test_certificate_transparency_vectors() -> None:
    log = MemoryTree()
    assert log.root() == EMPTY_ROOT
    for data, root in zip(CT_INPUTS, CT_ROOTS, strict=True):
        log.append(bytes.fromhex(data))
        assert log.root().hex() == root


def test_whole_levels_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """This is how a bundle's log is computed. The other way needs 1.7 GB for eight million entries."""
    log = tree(300)
    monkeypatch.setattr("csci.merkle.PORTION", 7)
    for size in (0, 1, 2, 3, 13, 14, 15, 28, 29, 299, 300):
        level = b"".join(log.read(0, index) for index in range(size))
        for height in range(1, 10):
            level = parents(level)
            assert level == b"".join(log.read(height, index) for index in range(size >> height))


def test_every_proof_for_small_trees() -> None:
    log = tree(33)
    leaves = [b"entry %d" % index for index in range(33)]
    for size in range(1, 34):
        root = log.root(size)
        assert root == naive_root(leaves[:size])
        for index in range(size):
            proof = inclusion_proof(index, size, log.read)
            assert verify_inclusion(index, size, leaf_hash(leaves[index]), proof, root)
            assert not verify_inclusion(index, size, leaf_hash(b"forged"), proof, root)
            if size > 1:
                assert not verify_inclusion((index + 1) % size, size, leaf_hash(leaves[index]), proof, root)
        for older in range(size + 1):
            proof = consistency_proof(older, size, log.read)
            assert verify_consistency(older, size, log.root(older), root, proof)


@settings(max_examples=200, deadline=None)
@given(st.integers(1, 300), st.integers(0, 299), st.integers(0, 299), st.binary(min_size=1, max_size=4))
def test_rewritten_history_is_detected(size: int, older: int, victim: int, forged: bytes) -> None:
    older, victim = older % size + 1, victim % size
    honest, rewritten = MemoryTree(), MemoryTree()
    for index in range(size):
        honest.append(b"%d" % index)
        rewritten.append(b"x" + forged if index == victim else b"%d" % index)
    proof = consistency_proof(older, size, rewritten.read)
    consistent = verify_consistency(older, size, honest.root(older), rewritten.root(), proof)
    # Changing an entry the witness has already seen must be caught; later entries are the hub's to choose.
    assert consistent == (victim >= older)


@given(st.integers(1, 64), st.data())
def test_corrupted_proofs_fail(size: int, data: st.DataObject) -> None:
    log = tree(size)
    index = data.draw(st.integers(0, size - 1))
    proof = inclusion_proof(index, size, log.read)
    leaf = leaf_hash(b"entry %d" % index)
    assert not verify_inclusion(index, size, leaf, [*proof, b"\0" * 32], log.root())
    assert not verify_inclusion(index, size, leaf, [*proof, b"short"], log.root())
    if proof:
        assert not verify_inclusion(index, size, leaf, proof[:-1], log.root())
        position = data.draw(st.integers(0, len(proof) - 1))
        broken = [*proof]
        broken[position] = bytes(32)
        assert not verify_inclusion(index, size, leaf, broken, log.root())


def test_a_short_proof_does_not_vouch_for_a_long_log() -> None:
    """The size is signed next to the root. A proof cannot tell 5 entries from 8, but it can tell 8 from 9 and from a million."""
    log = tree(33)
    for size in range(2, 34):
        for older in range(1, size):
            proof = consistency_proof(older, size, log.read)
            for claimed in (*range(older, 70), 10**6):
                if (claimed - 1).bit_length() != (size - 1).bit_length():
                    assert not verify_consistency(older, claimed, log.root(older), log.root(size), proof)


def test_edge_cases() -> None:
    log = tree(5)
    assert verify_consistency(0, 5, EMPTY_ROOT, log.root(), [])
    assert not verify_consistency(0, 5, b"\1" * 32, log.root(), []), "an old size of zero must come with the empty root"
    assert not verify_consistency(5, 3, log.root(5), log.root(3), [])
    assert not verify_consistency(3, 5, log.root(3), log.root(5), [])
    assert not verify_inclusion(5, 5, leaf_hash(b"x"), [], log.root())
    for arguments in [(5, 5), (-1, 5), (0, 0)]:
        with pytest.raises(ValueError, match="not in a tree"):
            inclusion_proof(*arguments, log.read)
    with pytest.raises(ValueError, match="no consistency proof"):
        consistency_proof(4, 3, log.read)
