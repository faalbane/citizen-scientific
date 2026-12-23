"""Messages between harness, tools and hub. The signed evidence itself lives in :mod:`csci.evidence`."""

from __future__ import annotations

from typing import Annotated, Final, Literal

from pydantic import AfterValidator, Field

from csci.evidence import Signature, Vote
from csci.model import IdentityId, Line, Manifest, Model, NodeId, Outcome, Policy, Unit, _one_line

LEASE_ID_LENGTH: Final = 32
LeaseId = Annotated[str, Field(pattern=r"\A[0-9a-f]{32}\z")]
WorkerName = Annotated[str, Field(min_length=1, max_length=40), AfterValidator(_one_line)]
Platform = Literal["linux-x86_64", "linux-arm64", "macos-arm64", "macos-x86_64", "windows-x86_64", "other"]


class HubInfo(Model):
    hub: IdentityId
    name: Line
    version: str
    runtime: str
    time: int
    registration: Literal["open", "approved"]
    heartbeat_seconds: int


class RegisterRequest(Model):
    """Everything a hub learns about a volunteer, besides the address any web server sees."""

    name: WorkerName
    platform: Platform


class LeaseRequest(Model):
    slots: int = Field(ge=1, le=256)
    memory_bytes: int = Field(ge=0)
    runtime: str = Field(max_length=128)


class LeaseGrant(Model):
    lease: LeaseId
    unit: Unit
    policy: Policy


class LeaseReply(Model):
    leases: list[LeaseGrant]
    retry_after: int  # seconds, when there was nothing to do
    waiting: dict[str, int]  # why not: reason -> number of tasks


ReleaseReason = Literal[
    # The volunteer's choice. Costs nothing and says nothing.
    "shutdown",
    "declined",
    # This machine could not finish the unit. See csci.runtime.errors.
    "cancelled",
    "crashed",
    "engine",
    "mismatch",
    "protocol",
    "stack_overflow",
    "timeout",
    "unsupported",
]


class ReleaseRequest(Model):
    reason: ReleaseReason
    detail: str = Field(default="", max_length=2000)


class VoteRequest(Model):
    vote: Vote
    outcome: Outcome


class VoteReply(Model):
    state: Literal["counted", "late"]


class SubmitRequest(Model):
    manifest: Manifest
    signature: Signature


class SubmitReply(Model):
    run: NodeId
