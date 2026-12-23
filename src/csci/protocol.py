"""Messages between harness, tools and hub. The signed evidence itself lives in :mod:`csci.evidence`."""

from __future__ import annotations

from typing import Annotated, Final, Literal

from pydantic import AfterValidator, Field

from csci.evidence import Signature, Vote
from csci.model import (
    MAX_FILES,
    Digest,
    IdentityId,
    Line,
    Manifest,
    Model,
    NodeId,
    Outcome,
    Policy,
    Unit,
    _one_line,
    at_most,
)

LeaseId = Annotated[str, Field(pattern=r"\A[0-9a-f]{32}\z")]
WorkerName = Annotated[str, Field(min_length=1, max_length=40), AfterValidator(_one_line)]
MAX_SLOTS: Final = 256
Platform = Literal["linux-x86_64", "linux-arm64", "macos-arm64", "macos-x86_64", "windows-x86_64", "other"]


class HubInfo(Model):
    """What a hub says about itself. Shown to volunteers before they trust it, hence nothing but plain lines of text."""

    hub: IdentityId
    name: Line
    version: Line
    runtime: Line
    time: int = Field(ge=0, le=10**12)
    registration: Literal["open", "approved"]
    heartbeat_seconds: int = Field(ge=1)
    max_fuel: int = Field(ge=0)
    max_memory_bytes: int = Field(ge=0)


class RegisterRequest(Model):
    """Everything a hub learns about a volunteer, besides the address any web server sees."""

    name: WorkerName
    platform: Platform


class LeaseRequest(Model):
    slots: int = Field(ge=1, le=MAX_SLOTS)
    memory_bytes: int = Field(ge=0)
    runtime: str = Field(max_length=128)


class LeaseGrant(Model):
    lease: LeaseId
    unit: Unit
    policy: Policy
    # Of the kernel and every input file, so that a harness knows what a task takes before it downloads anything.
    sizes: Annotated[dict[Digest, Annotated[int, Field(ge=0)]], at_most(MAX_FILES + 1)]


class LeaseReply(Model):
    # At most what was asked for. Stop at the first bad one: describing every mistake in megabytes of rubbish takes gigabytes.
    leases: list[LeaseGrant] = Field(max_length=MAX_SLOTS, fail_fast=True)
    retry_after: int = Field(ge=0)  # seconds, when there was nothing to do
    waiting: Annotated[dict[Line, int], at_most(100)]  # why not: reason -> number of tasks
    drained: bool  # no computation is running at all


ReleaseReason = Literal[
    # Stopping for now. The same volunteer may take the task again.
    "shutdown",
    "cancelled",
    # Not for this computer: too long, too big, inputs unreachable. Says nothing about the task.
    "declined",
    "timeout",
    # The sandbox failed. See csci.runtime.errors.
    "crashed",
    "engine",
    "mismatch",
    "protocol",
    "stack_overflow",
    "unsupported",
]


class ReleaseRequest(Model):
    reason: ReleaseReason
    detail: str = Field(default="", max_length=2000)


class VoteRequest(Model):
    vote: Vote
    outcome: Outcome


class SubmitRequest(Model):
    manifest: Manifest
    signature: Signature


class SubmitReply(Model):
    run: NodeId
