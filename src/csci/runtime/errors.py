"""Failures of the *host*, as opposed to deterministic verdicts about the guest."""

from __future__ import annotations

from typing import Literal

HostErrorCode = Literal[
    "cancelled",  # the caller asked us to stop
    "crashed",  # the sandbox process died (including the kernel's OOM killer)
    "engine",  # the engine failed in a way that is not part of its specified behaviour
    "mismatch",  # inputs do not match the digests the unit names
    "protocol",  # the sandbox process sent something malformed
    "stack_overflow",  # native stack depth is CPU-dependent, so this proves nothing about the unit
    "timeout",  # wall-clock limit of this machine's owner
    "unsupported",  # wrong runtime id or engine version
]


class HostError(Exception):
    """This machine could not finish the unit.

    Another machine might. A host error therefore says nothing about the unit, is never attested, and never
    becomes a vote.
    """

    def __init__(self, code: HostErrorCode, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code: HostErrorCode = code
        self.message = message
