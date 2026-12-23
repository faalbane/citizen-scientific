"""Every volunteer is a witness.

The harness remembers the last signed checkpoint of each hub's log and accepts a newer one only with proof that it merely
extends the old. A hub that rewrites its history is therefore caught by the people who work for it, and the two
contradicting signed checkpoints are portable evidence against it.
"""

from __future__ import annotations

import secrets
from pathlib import Path

from csci.checkpoint import Checkpoint, CheckpointError
from csci.client import HubClient, HubRefused, HubUnreachable
from csci.evidence import EMPTY_VIEW, LogView
from csci.identity import short_id
from csci.merkle import verify_consistency


class LogTampered(Exception):
    """The hub signed two histories that cannot both be true."""


class Witness:
    def __init__(self, client: HubClient, directory: Path) -> None:
        self._client = client
        self._directory = directory
        self._directory.mkdir(parents=True, exist_ok=True)
        self._hub = client.hub
        self._file = directory / f"{short_id(self._hub)}.checkpoint"
        self._seen = self._remembered()

    def _remembered(self) -> Checkpoint | None:
        try:
            return Checkpoint.verify(self._file.read_text(encoding="utf-8"), self._hub)
        except FileNotFoundError:
            return None
        except CheckpointError:
            self._file.unlink(missing_ok=True)  # damaged on disk; start over from what the hub says now
            return None

    @property
    def view(self) -> LogView:
        """The log as last verified. Volunteers sign this into every result."""
        if self._seen is None:
            return EMPTY_VIEW
        return LogView(size=self._seen.size, root="sha256:" + self._seen.root.hex())

    def update(self) -> LogView:
        """Fetch the current checkpoint and check that it extends the one we know."""
        note = self._client.get("/v1/log/checkpoint").decode("utf-8", "replace")
        try:
            current = Checkpoint.verify(note, self._hub)
        except CheckpointError as exc:
            raise HubUnreachable(f"the hub's checkpoint is not valid: {exc}") from exc
        if current.origin != self._hub:
            raise HubUnreachable("the hub's checkpoint belongs to another log")
        seen = self._seen
        if seen is None:
            self._remember(note, current)
            return self.view
        # An older checkpoint can simply be a delayed answer. It still has to fit into the history we know.
        older, newer = (seen, current) if seen.size <= current.size else (current, seen)
        if not self._consistent(older, newer):
            self._accuse(note, current)
        if current.size > seen.size:
            self._remember(note, current)
        return self.view

    def _consistent(self, older: Checkpoint, newer: Checkpoint) -> bool:
        if older.size == newer.size:
            return older.root == newer.root
        if older.size == 0:
            return True
        try:
            proof = self._client.proof(f"/v1/log/consistency/{older.size}/{newer.size}")
        except HubRefused:
            return False  # an honest hub can always prove this
        return verify_consistency(older.size, newer.size, older.root, newer.root, proof)

    def _remember(self, note: str, checkpoint: Checkpoint) -> None:
        partial = self._file.with_name(f"{self._file.name}.{secrets.token_hex(4)}")
        partial.write_text(note, encoding="utf-8")
        partial.replace(self._file)
        self._seen = checkpoint

    def _accuse(self, note: str, current: Checkpoint) -> None:
        assert self._seen is not None
        evidence = self._directory / f"{short_id(self._hub)}.conflict-{current.size}-{current.root.hex()[:8]}"
        evidence.write_text(note, encoding="utf-8")
        raise LogTampered(
            f"This hub has rewritten its history. It signed a log of {self._seen.size} entries that its current log of "
            f"{current.size} entries does not contain. Contributing has stopped. The two signed checkpoints that prove it "
            f"are in {self._file} and {evidence}; please send them to the project."
        )
