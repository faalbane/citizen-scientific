"""The log speaks a common language. Everything in capitals here was made by Go's checksum database code.

That is ``golang.org/x/mod/sumdb/tlog`` and ``.../note``, v0.44.0. It also accepts what csci makes: the served checkpoints
with their ``csci-retracted`` line, and every inclusion and consistency proof.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable

import pytest

from csci import checkpoint, merkle
from csci.checkpoint import NONE_RETRACTED, Checkpoint, CheckpointError
from csci.identity import Identity
from tests.evidence.forge import HUB, Forge, chain

# SHA-256 over, for every size up to 40: the root, all inclusion proofs, and the consistency proofs from all sizes.
TREES = "929052d95ad187f681b8c3c71f22a72df3382bce81f9ce5691662a988aaaba24"
KEY = "ed25519:ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
TEXT = f"""\
{KEY}
40
mwoi+v7WeeF6V9ggbx87JBr5tF/kpLK2qrOfOBn031Y=
csci-retracted sha256:52159c0996e39e1ffd430da273f8ce642f55574364b73d99a3d4f64cc7f56df2
"""
SIGNATURE = (
    f"\u2014 {KEY} fyz6Y28CdjfR20jYjTYwhAzfJ9xj6nlDH6utByYjtAZ8/XkzDa/R78xudm2fRZDZjihQ0zG+w7pFRzwkI1h7xTXJNQQ=\n"
)
WITNESS = (
    "\u2014 witness.example/w1 "
    "YyfHyxrAkmxD4aul1Z9uVVwqGe4PuLd4ClII+kv+0zJjyu2tpvpQR4NcAxWwAvwN763hZQX4QkPNfgKlLsColQ0gkgU=\n"
)


def go_tree() -> merkle.MemoryTree:
    tree = merkle.MemoryTree()
    for index in range(40):
        tree.append(b"record %d" % index)
    return tree


def test_the_same_trees_and_proofs() -> None:
    tree, everything = go_tree(), hashlib.sha256()
    for size in range(1, 41):
        everything.update(tree.root(size))
        for index in range(size):
            everything.update(b"".join(merkle.inclusion_proof(index, size, tree.read)))
        for older in range(1, size + 1):
            everything.update(b"".join(merkle.consistency_proof(older, size, tree.read)))
    assert everything.hexdigest() == TREES


def test_notes_signed_by_go() -> None:
    expected = Checkpoint(KEY, 40, go_tree().root(), NONE_RETRACTED)
    for note in (f"{TEXT}\n{SIGNATURE}", f"{TEXT}\n{WITNESS}{SIGNATURE}", f"{TEXT}\n{SIGNATURE}{WITNESS}"):
        assert Checkpoint.verify(note, KEY) == Checkpoint.verify(note.encode(), KEY) == expected
    assert expected.sign(Identity.from_seed(b"\x07" * 32)) == f"{TEXT}\n{SIGNATURE}", (
        "Ed25519 signatures are deterministic"
    )


BLOB = SIGNATURE.split(" ")[2]
REJECTED_BY_GO: dict[str, str] = {
    "no line break at the end": f"{TEXT}\n{SIGNATURE[:-1]}",
    "no line break after another signature": f"{TEXT}\n{SIGNATURE}\u2014 w AAAAAAAAA",
    "a blank line at the end": f"{TEXT}\n{SIGNATURE}\n",
    "no signature": f"{TEXT}\n",
    "nothing": "",
    "Windows line breaks": f"{TEXT}\n{SIGNATURE}".replace("\n", "\r\n"),
    "a wrong signature before the right one": f"{TEXT}\n{SIGNATURE.replace('NQQ=', 'NQA=')}{SIGNATURE}",
    "a signature that is not base64": f"{TEXT}\n{SIGNATURE}\u2014 w ***\n",
    "a signature that is too short": f"{TEXT}\n{SIGNATURE}\u2014 w AAAA\n",
    "a signature by nobody": f"{TEXT}\n{SIGNATURE}\u2014  {BLOB}",
    "a signature by a+b": f"{TEXT}\n{SIGNATURE}\u2014 a+b {BLOB}",
    "a signature without a dash": f"{TEXT}\n{SIGNATURE}{SIGNATURE[2:]}",
    "a control character": f"{TEXT}\n{SIGNATURE}{WITNESS.replace('w1', chr(1))}",
    "lines that only Unicode separates": f"{TEXT}\n{SIGNATURE[:-1]}\x85{WITNESS}",
    "too many signatures": f"{TEXT}\n{SIGNATURE}{WITNESS * 100}",
}


@pytest.mark.parametrize("flaw", REJECTED_BY_GO)
def test_notes_that_go_rejects(flaw: str) -> None:
    """Otherwise a hub could show a checkpoint to some people that others cannot open."""
    with pytest.raises(CheckpointError):
        Checkpoint.verify(REJECTED_BY_GO[flaw], KEY)


def test_a_note_that_is_not_text() -> None:
    with pytest.raises(CheckpointError, match="UTF-8"):
        Checkpoint.verify(f"{TEXT}\n{SIGNATURE}".encode() + b"\xe2\x80\x94 w\xff AAAAAAAA\n", KEY)


def signed(edit: Callable[[str], str]) -> str:
    """A note with a valid signature of the hub under an unusual text."""

    class Unusual(Checkpoint):
        def body(self) -> str:
            return edit(super().body())

    forge = Forge()
    forge.run(chain(1))
    return Unusual(HUB.id, forge.tree.size, forge.tree.root()).sign(HUB)


@pytest.mark.parametrize(
    "edit",
    [
        lambda text: text.replace("\n2\n", "\n02\n"),
        lambda text: text.replace("\n2\n", "\n+2\n"),
        lambda text: text.replace("\n2\n", "\n-2\n"),
        lambda text: text.replace("\n2\n", "\n\u0662\n"),
        lambda text: text.replace("\n2\n", "\n" + "9" * 16 + "\n"),
        lambda text: text.replace("\n2\n", "\n" + "9" * 5000 + "\n"),
        lambda text: text.replace("\n2\n", "\n0\n"),
        lambda text: text.replace("sha256:", "sha512:"),
        lambda text: text + "another extension\n",
        lambda text: text.replace("=\n", "\n"),
        lambda text: "\n".join(text.split("\n")[:3]) + "\n",
        lambda text: text.replace(text.split("\n")[2], base64.b64encode(bytes(31)).decode()),
    ],
)
def test_statements_that_make_no_sense_even_if_signed(edit: Callable[[str], str]) -> None:
    assert Checkpoint.verify(signed(lambda text: text), HUB.id).size == 2
    with pytest.raises(CheckpointError):
        Checkpoint.verify(signed(edit), HUB.id)


def test_the_example_in_the_documentation_is_real() -> None:
    hub = Identity.from_seed(b"h" * 32)
    root = base64.b64decode("CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=")
    note = Checkpoint(hub.id, 1523, root).sign(hub)
    assert checkpoint.__doc__ is not None
    shown = checkpoint.__doc__.split("::\n\n")[1].replace("    ", "").removesuffix("...\n")
    assert note.startswith(shown)
