"""Every volunteer is a witness.

The harness remembers the last signed checkpoint of each hub's log and accepts a newer one only with proof that it merely
extends the old. A hub that rewrites its history is therefore caught by the people who work for it. The two signed checkpoints
are portable evidence against it: whoever has them can ask the hub to prove that one log continues the other.
"""

from __future__ import annotations

import secrets
import threading
from pathlib import Path

from csci.canonical import digest_bytes
from csci.checkpoint import Checkpoint, CheckpointError
from csci.client import MAX_SMALL_BYTES, HubClient, HubRefused, HubUnreachable
from csci.evidence import LogView
from csci.merkle import EMPTY_ROOT, verify_consistency
from csci.paths import patiently


class LogTampered(Exception):
    """The hub signed two histories and cannot show that they are one."""


def current_checkpoint(client: HubClient) -> tuple[bytes, Checkpoint]:
    """The hub's latest statement about its log: the signed note, and what it says."""
    note = client.get("/v1/log/checkpoint", MAX_SMALL_BYTES)
    try:
        checkpoint = Checkpoint.verify(note, client.hub)
    except CheckpointError as exc:
        raise HubUnreachable(f"the hub's checkpoint is not valid: {exc}") from exc
    if checkpoint.origin != client.hub:
        raise HubUnreachable("the hub's checkpoint belongs to another log")
    return note, checkpoint


def continues(client: HubClient, older: Checkpoint, newer: Checkpoint) -> bool:
    """Whether the hub can prove that its log grew from ``older`` to ``newer`` and that nothing in it was changed."""
    if older.size == newer.size:
        # The list of retractions follows from the entries, so the same log always has the same one.
        return (older.root, older.retracted) == (newer.root, newer.retracted)
    if older.size == 0:
        return True
    try:
        proof = client.proof(f"/v1/log/consistency/{older.size}/{newer.size}")
    except HubRefused as exc:
        if exc.status != 400:
            # Overloaded, or its disk is full. That is no reason to accuse anybody.
            raise HubUnreachable(f"the hub cannot prove anything about its log right now: {exc}") from exc
        return False  # an honest hub can always prove this
    except (KeyError, TypeError, ValueError):
        return False  # signed by the hub, and not a proof
    return verify_consistency(older.size, newer.size, older.root, newer.root, proof)


class Witness:
    def __init__(self, client: HubClient, directory: Path) -> None:
        self._client = client
        directory.mkdir(parents=True, exist_ok=True)
        # Named after the whole key. Somebody could find a key that begins like another hub's, and take over its file.
        self._file = directory / f"{client.hub.removeprefix('ed25519:')}.checkpoint"
        self._updating = threading.Lock()
        self._note, self._seen = self._remembered()

    def _remembered(self) -> tuple[bytes, Checkpoint]:
        try:
            note = self._file.read_bytes()
            return note, Checkpoint.verify(note, self._client.hub)
        except (FileNotFoundError, CheckpointError):
            # The first time here, or damaged on disk. Start from what is true of every log: once it was empty.
            return b"", Checkpoint(self._client.hub, 0, EMPTY_ROOT)

    @property
    def view(self) -> LogView:
        """The log as last verified. Volunteers sign this into every result."""
        return LogView(size=self._seen.size, root="sha256:" + self._seen.root.hex())

    def update(self) -> LogView:
        """Fetch the current checkpoint and check that it extends the one we know."""
        with self._updating:
            note, current = current_checkpoint(self._client)
            # An older checkpoint can simply be a delayed answer. It still has to fit into the history we know.
            older, newer = (self._seen, current) if self._seen.size <= current.size else (current, self._seen)
            if not continues(self._client, older, newer):
                self._accuse(note, current)
            if current.size > self._seen.size:
                self._remember(note, current)
            return self.view

    def _remember(self, note: bytes, checkpoint: Checkpoint) -> None:
        partial = self._file.with_name(f"{self._file.name}.{secrets.token_hex(4)}")
        partial.write_bytes(note)
        patiently(lambda: partial.replace(self._file))
        self._note, self._seen = note, checkpoint

    def _accuse(self, note: bytes, current: Checkpoint) -> None:
        """Keep both statements where nothing overwrites them, and stop."""
        evidence = [
            self._file.with_name(f"{self._file.stem}.conflict-{digest_bytes(n)[7:23]}") for n in (self._note, note)
        ]
        for file, content in zip(evidence, (self._note, note), strict=True):
            file.write_bytes(content)
        raise LogTampered(
            f"This hub has lost or rewritten part of its history. It signed a log of {self._seen.size} entries and now signs "
            f"one of {current.size}, and it cannot prove that one continues the other. Contributing has stopped. The two "
            f"signed checkpoints are in {evidence[0]} and {evidence[1]}; please send them to the project."
        )
