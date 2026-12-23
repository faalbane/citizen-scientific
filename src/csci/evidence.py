"""What gets signed, what gets logged, and what those records do and do not show.

The hub keeps one append-only log. Its entries are:

* ``run``: somebody submitted this computation, *before* any result existed;
* ``accept``: this outcome was accepted for this unit, with the signed votes behind it;
* ``audit``: the hub later re-executed an accepted unit and got the same outcome;
* ``retract``: an accepted outcome turned out to be wrong.

A volunteer's signature shows that the holder of a key vouched for an outcome. It does **not** show who holds the key: a
hub can create as many keys as it likes. Only recomputing a result, or re-running its checker, removes trust from the
picture, which is why :mod:`csci.verify` reports those separately from signatures.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal

from pydantic import Field, TypeAdapter

from csci.canonical import tagged_bytes
from csci.identity import Identity, verify_object
from csci.merkle import EMPTY_ROOT
from csci.model import Digest, IdentityId, Line, Model, NodeId, Outcome, Policy, Unit

Signature = Annotated[str, Field(min_length=88, max_length=88)]
Challenge = Annotated[str, Field(pattern=r"\A[0-9a-f]{64}\z")]
MAX_VOTES: Final = 64


class LogView(Model):
    """The state of the hub's log as one volunteer last verified it."""

    size: int = Field(ge=0)
    root: Digest


EMPTY_VIEW: Final = LogView(size=0, root="sha256:" + EMPTY_ROOT.hex())


class Attestation(Model):
    """ "I ran this unit for this hub under this policy, and got this outcome."

    The harness computes every digest itself from what it fetched and executed; it never signs a value it was told.
    ``log`` pins the volunteer's view of the hub's history, so a hub that shows different logs to different people is
    contradicted by the very votes it publishes.
    """

    hub: IdentityId
    worker: IdentityId
    unit: Digest
    policy: Digest
    outcome: Digest
    log: LogView


class Vote(Model):
    attestation: Attestation
    signature: Signature

    @classmethod
    def sign(cls, attestation: Attestation, worker: Identity) -> Vote:
        return cls(attestation=attestation, signature=worker.sign_object("attestation", attestation.to_wire()))

    def is_valid(self) -> bool:
        return verify_object(self.attestation.worker, "attestation", self.attestation.to_wire(), self.signature)


class Submission(Model):
    """What a scientist signs: "run this manifest on this hub"."""

    hub: IdentityId
    manifest: Digest


class RunEntry(Model):
    kind: Literal["run"] = "run"
    run: NodeId
    submission: Submission
    submitter: IdentityId
    signature: Signature
    submitted_at: int

    def is_valid(self) -> bool:
        return verify_object(self.submitter, "submission", self.submission.to_wire(), self.signature)


class Claims(Model):
    """Things only the hub says. Useful to read, worthless as evidence."""

    method: Literal["quorum", "certificate", "audit"]
    audited: bool
    accepted_at: int


class AcceptEntry(Model):
    kind: Literal["accept"] = "accept"
    unit: Unit
    policy: Policy
    outcome: Outcome
    votes: list[Vote] = Field(max_length=MAX_VOTES)
    dissent: list[Vote] = Field(max_length=MAX_VOTES)
    challenge: Challenge | None = None  # what the hub's checker run used; a verifier always draws its own
    claims: Claims


class AuditEntry(Model):
    kind: Literal["audit"] = "audit"
    index: int = Field(ge=0)
    audited_at: int


class RetractEntry(Model):
    kind: Literal["retract"] = "retract"
    index: int = Field(ge=0)
    outcome: Outcome | None  # what re-execution gave, so that anybody can check who was right
    reason: Line
    retracted_at: int


LogEntry = Annotated[RunEntry | AcceptEntry | AuditEntry | RetractEntry, Field(discriminator="kind")]
_LOG_ENTRY: Final[TypeAdapter[RunEntry | AcceptEntry | AuditEntry | RetractEntry]] = TypeAdapter(LogEntry)


def parse_log_entry(value: object) -> RunEntry | AcceptEntry | AuditEntry | RetractEntry:
    return _LOG_ENTRY.validate_python(value)


def leaf_data(entry: Model) -> bytes:
    """The bytes a log entry contributes to the Merkle tree."""
    return tagged_bytes("receipt", entry.to_wire())
