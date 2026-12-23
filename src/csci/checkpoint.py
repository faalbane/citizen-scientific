"""Signed log checkpoints in the C2SP ``signed-note`` / ``tlog-checkpoint`` text format.

Using the format Go's checksum database and Sigsum-style witnesses already speak means a hub's log can be
monitored by existing tools, not only by csci. The fourth line is an extension, which the format allows and other tools
ignore. It commits the hub to a list of retracted entries: a Merkle proof can show that a receipt is in the log, but never
that no retraction of it is. A hub can still leave one out, but then it has signed a statement that its own log refutes::

    ed25519:54b0d81d0fa7d00e4a7d600dfaba6f2b22035b22fe335e17edf5f9aa5bb05074
    1523
    CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=
    csci-retracted sha256:52159c0996e39e1ffd430da273f8ce642f55574364b73d99a3d4f64cc7f56df2

    — ed25519:54b0d81d0fa7d00e4a7d600dfaba6f2b22035b22fe335e17edf5f9aa5bb05074 Z0Uskf6syh2rYfxQnLWLRoBh...
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from csci.canonical import digest_object, is_digest
from csci.identity import Identity, public_key_bytes, verify_bytes
from csci.merkle import EMPTY_ROOT, HASH_SIZE
from csci.text import is_plain

_ED25519: Final = b"\x01"
_SIG_PREFIX: Final = "\u2014 "  # em dash, space: fixed by the signed-note format
_MAX_SIGNATURES: Final = 100
_RETRACTED_PREFIX: Final = "csci-retracted "
_SIZE_RE: Final = re.compile(r"\A(?:0|[1-9][0-9]{0,14})\Z")  # stays within the integers that canonical JSON can hold


def retracted_digest(indexes: Iterable[int]) -> str:
    """Commitment to the set of retracted log entries."""
    return digest_object("retracted", sorted(set(indexes)))


NONE_RETRACTED: Final = retracted_digest([])


class CheckpointError(ValueError):
    """The checkpoint is malformed or its signature does not verify."""


def _key_hash(name: str, public_key: bytes) -> bytes:
    return hashlib.sha256(name.encode("utf-8") + b"\n" + _ED25519 + public_key).digest()[:4]


def _is_name(name: str) -> bool:
    return bool(name) and "+" not in name and not any(char.isspace() for char in name)


def _check_origin(origin: str) -> None:
    if not _is_name(origin) or not is_plain(origin):
        raise CheckpointError(f"invalid log origin {origin[:100]!r}: must be non-empty, without spaces or '+'")


def _decode(text: str, what: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except ValueError as exc:
        raise CheckpointError(f"{what} is not base64") from exc


@dataclass(frozen=True)
class Checkpoint:
    """A commitment to the first ``size`` entries of the log named ``origin``, and to which of them are retracted."""

    origin: str
    size: int
    root: bytes
    retracted: str = NONE_RETRACTED

    def body(self) -> str:
        root = base64.b64encode(self.root).decode("ascii")
        return f"{self.origin}\n{self.size}\n{root}\n{_RETRACTED_PREFIX}{self.retracted}\n"

    def sign(self, hub: Identity) -> str:
        _check_origin(self.origin)
        body = self.body()
        signature = hub.sign_bytes(body.encode("utf-8"))
        blob = base64.b64encode(_key_hash(self.origin, hub.public_bytes) + signature).decode("ascii")
        return f"{body}\n{_SIG_PREFIX}{self.origin} {blob}\n"

    @classmethod
    def verify(cls, note: str | bytes, hub_id: str) -> Checkpoint:
        """Parse a signed note and check the hub's signature. Raises :class:`CheckpointError`.

        As strict about the note as the reference implementation, Go's ``note.Open``: a checkpoint that one of the two
        accepts and the other does not would let a hub tell different things to different people.
        """
        if isinstance(note, bytes):
            try:
                note = note.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CheckpointError("checkpoint is not valid UTF-8") from exc
        if any(char < " " and char != "\n" for char in note):
            raise CheckpointError("checkpoint contains control characters")
        body, _, signatures = note.partition("\n\n")
        if not signatures.endswith("\n"):
            raise CheckpointError("checkpoint has no signature block")
        checkpoint = cls._parse(body)
        checkpoint._check_signatures(hub_id, body + "\n", signatures[:-1].split("\n"))
        return checkpoint

    @classmethod
    def _parse(cls, body: str) -> Checkpoint:
        lines = body.split("\n")
        if len(lines) != 4 or not lines[3].startswith(_RETRACTED_PREFIX):
            raise CheckpointError("checkpoint body must have an origin, a size, a root and a csci-retracted line")
        origin, size, root_text, retracted = *lines[:3], lines[3].removeprefix(_RETRACTED_PREFIX)
        _check_origin(origin)
        if _SIZE_RE.match(size) is None:
            raise CheckpointError(f"invalid tree size {size[:20]!r}")
        root = _decode(root_text, "root hash")
        if len(root) != HASH_SIZE or base64.b64encode(root).decode("ascii") != root_text:
            raise CheckpointError("root hash is not a canonical 32-byte value")
        if not is_digest(retracted):
            raise CheckpointError("invalid csci-retracted digest")
        if size == "0" and (root, retracted) != (EMPTY_ROOT, NONE_RETRACTED):
            raise CheckpointError("an empty log has a fixed root and no retractions")
        return cls(origin, int(size), root, retracted)

    @staticmethod
    def has_only_the_hubs_signature(note: bytes) -> bool:
        """Whether nothing else follows the text of a note that :meth:`verify` accepted, and even that is spelled as usual."""
        last = note.decode("utf-8").partition("\n\n")[2].removesuffix("\n")
        spelling = last.rpartition(" ")[2]
        return "\n" not in last and base64.b64encode(_decode(spelling, "signature")).decode("ascii") == spelling

    def _check_signatures(self, hub_id: str, body: str, lines: list[str]) -> None:
        """Exactly one signature matters. Others may be there, from independent witnesses, but must be well-formed."""
        if len(lines) > _MAX_SIGNATURES:
            raise CheckpointError("checkpoint has too many signatures")
        wanted, valid = (self.origin, _key_hash(self.origin, public_key_bytes(hub_id))), None
        for line in lines:
            name, _, blob_text = line.removeprefix(_SIG_PREFIX).partition(" ")
            blob = _decode(blob_text, "signature")
            if not line.startswith(_SIG_PREFIX) or not _is_name(name) or len(blob) < 5:
                raise CheckpointError("malformed signature line")
            if valid is None and (name, blob[:4]) == wanted:
                valid = verify_bytes(hub_id, body.encode("utf-8"), blob[4:])
        if not valid:
            raise CheckpointError("no valid signature by the expected hub key")
