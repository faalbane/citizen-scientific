"""Signed log checkpoints in the C2SP ``signed-note`` / ``tlog-checkpoint`` text format.

Using the format Go's checksum database and Sigsum-style witnesses already speak means a hub's log can be
monitored by existing tools, not only by csci. The fourth line is an extension, which the format allows and other tools
ignore. It commits the hub to the complete list of retracted entries: a Merkle proof can show that a receipt is in the
log, but never that no retraction of it is::

    csci.example.org/log
    1523
    CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=
    csci-retracted sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945

    — csci.example.org/log Az3grlgtzPICa5OS8npVmf1Myq/5IZniMp+ZJurmRDeOoRDe4URYN7u5/Zhcyv2q1gGzGku9nTo+zyWE+xeMcTOAYQ8=
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from csci.canonical import digest_object, is_digest
from csci.identity import Identity, public_key_bytes, verify_bytes

_ED25519: Final = b"\x01"
_SIG_PREFIX: Final = "\u2014 "  # em dash, space: fixed by the signed-note format
_RETRACTED_PREFIX: Final = "csci-retracted "


def retracted_digest(indexes: Iterable[int]) -> str:
    """Commitment to the set of retracted log entries."""
    return digest_object("retracted", sorted(set(indexes)))


NONE_RETRACTED: Final = retracted_digest([])


class CheckpointError(ValueError):
    """The checkpoint is malformed or its signature does not verify."""


def _key_hash(name: str, public_key: bytes) -> bytes:
    return hashlib.sha256(name.encode("utf-8") + b"\n" + _ED25519 + public_key).digest()[:4]


def _check_origin(origin: str) -> None:
    if not origin or any(c.isspace() or c == "+" for c in origin) or not origin.isprintable():
        raise CheckpointError(f"invalid log origin {origin!r}: must be non-empty, without spaces or '+'")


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
    def verify(cls, note: str, hub_id: str) -> Checkpoint:
        """Parse a signed note and check the hub's signature. Raises :class:`CheckpointError`."""
        body, separator, signatures = note.partition("\n\n")
        if not separator:
            raise CheckpointError("checkpoint has no signature block")
        body += "\n"
        lines = body.split("\n")
        if len(lines) != 5 or lines[4] != "" or not lines[3].startswith(_RETRACTED_PREFIX):
            raise CheckpointError("checkpoint body must have an origin, a size, a root and a csci-retracted line")
        origin, size_text, root_text = lines[:3]
        retracted = lines[3].removeprefix(_RETRACTED_PREFIX)
        if not is_digest(retracted):
            raise CheckpointError("invalid csci-retracted digest")
        _check_origin(origin)
        if not (size_text.isascii() and size_text.isdigit()) or (len(size_text) > 1 and size_text[0] == "0"):
            raise CheckpointError(f"invalid tree size {size_text!r}")
        try:
            root = base64.b64decode(root_text, validate=True)
        except binascii.Error as exc:
            raise CheckpointError("root hash is not base64") from exc
        if len(root) != hashlib.sha256().digest_size or base64.b64encode(root).decode("ascii") != root_text:
            raise CheckpointError("root hash is not a canonical 32-byte value")

        public_key = public_key_bytes(hub_id)
        wanted = _key_hash(origin, public_key)
        # Other signatures (independent witnesses) may be present; ignore the ones that are not the hub's.
        for line in signatures.splitlines():
            if not line.startswith(_SIG_PREFIX):
                raise CheckpointError("malformed signature line")
            name, _, blob_text = line.removeprefix(_SIG_PREFIX).partition(" ")
            try:
                blob = base64.b64decode(blob_text, validate=True)
            except binascii.Error as exc:
                raise CheckpointError("signature is not base64") from exc
            if name == origin and blob[:4] == wanted and verify_bytes(hub_id, body.encode("utf-8"), blob[4:]):
                return cls(origin, int(size_text), root, retracted)
        raise CheckpointError("no valid signature by the expected hub key")
