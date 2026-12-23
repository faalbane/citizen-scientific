from __future__ import annotations

import pytest

from csci.checkpoint import Checkpoint, CheckpointError, retracted_digest
from csci.identity import Identity, public_key_bytes

HUB = Identity.from_seed(b"h" * 32)
CHECKPOINT = Checkpoint("hub.example.org/log", 1523, bytes(range(32)))


def test_round_trip() -> None:
    note = CHECKPOINT.sign(HUB)
    assert Checkpoint.verify(note, HUB.id) == CHECKPOINT
    lines = note.split("\n")
    assert lines[:3] == ["hub.example.org/log", "1523", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="]
    assert lines[3] == "csci-retracted " + retracted_digest([])
    assert lines[4] == ""
    assert lines[5].startswith("\u2014 hub.example.org/log ")


def test_retractions_are_part_of_the_commitment() -> None:
    honest = Checkpoint("log", 9, bytes(32), retracted_digest([7, 3]))
    assert Checkpoint.verify(honest.sign(HUB), HUB.id).retracted == retracted_digest([3, 7]) != retracted_digest([3])


def test_witness_cosignatures_are_allowed() -> None:
    witness = Identity.generate()
    extra = Checkpoint("witness.example", 1523, CHECKPOINT.root).sign(witness).split("\n\n")[1]
    assert Checkpoint.verify(CHECKPOINT.sign(HUB) + extra, HUB.id) == CHECKPOINT


@pytest.mark.parametrize(
    "tamper",
    [
        lambda note: note.replace("1523", "1524"),
        lambda note: note.replace("1523", "01523"),
        lambda note: note.replace("1523", "+1523"),
        lambda note: note.replace("hub.example.org", "hub.example.com", 1),
        lambda note: note.replace("AAEC", "AAED"),
        lambda note: note.split("\n\n")[0],
        lambda note: note.replace("\n\n", "\nextension line\n\n"),
        lambda note: note.replace("\u2014 ", "- "),
        lambda note: "",
    ],
)
def test_tampering_is_rejected(tamper) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(CheckpointError):
        Checkpoint.verify(tamper(CHECKPOINT.sign(HUB)), HUB.id)


def test_other_keys_are_rejected() -> None:
    with pytest.raises(CheckpointError):
        Checkpoint.verify(CHECKPOINT.sign(Identity.generate()), HUB.id)


@pytest.mark.parametrize("origin", ["", "has space", "a+b", "new\nline"])
def test_unsignable_origins(origin: str) -> None:
    with pytest.raises(CheckpointError):
        Checkpoint(origin, 0, bytes(32)).sign(HUB)


def test_public_key_is_the_identity() -> None:
    assert "ed25519:" + public_key_bytes(HUB.id).hex() == HUB.id
