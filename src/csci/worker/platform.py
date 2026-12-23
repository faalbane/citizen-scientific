"""What the harness tells a hub about this computer, and what it knows but keeps to itself."""

from __future__ import annotations

import os
import platform
import secrets
import sys
from typing import Final

from csci.protocol import Platform

_ADJECTIVES: Final = (
    "amber brave bright calm clever cosmic curious daring eager gentle golden hidden humble jolly keen lucid lucky mellow "
    "nimble patient polar quiet rapid silent silver solar steady swift tidal velvet vivid wandering warm wise"
).split()
_NOUNS: Final = (
    "albatross aurora axolotl badger beetle comet condor coral cuttlefish dolphin ember falcon fern firefly gecko glacier "
    "heron ibis kestrel lantern lichen lynx magpie manta marten meteor narwhal nebula otter owl petrel photon quasar raven "
    "salamander sparrow starling tardigrade tern wombat"
).split()

_MACHINES: Final = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}
_SYSTEMS: Final = {"linux": "linux", "darwin": "macos", "win32": "windows"}
_KNOWN: Final[dict[str, Platform]] = {
    "linux-x86_64": "linux-x86_64",
    "linux-arm64": "linux-arm64",
    "macos-arm64": "macos-arm64",
    "macos-x86_64": "macos-x86_64",
    "windows-x86_64": "windows-x86_64",
}


def platform_name() -> Platform:
    """Operating system family and processor type, nothing that identifies a machine."""
    machine = _MACHINES.get(platform.machine().lower(), "")
    return _KNOWN.get(f"{_SYSTEMS.get(sys.platform, '')}-{machine}", "other")


def pseudonym() -> str:
    """A friendly random name. Never derived from the user or host name, because names are public."""
    return f"{secrets.choice(_ADJECTIVES)}-{secrets.choice(_NOUNS)}-{secrets.randbelow(900) + 100}"


def usable_cores() -> int:
    if hasattr(os, "sched_getaffinity"):
        return max(1, len(os.sched_getaffinity(0)))
    return os.cpu_count() or 1


def total_memory() -> int:
    """Physical memory in bytes, or 4 GiB if this system does not say."""
    try:
        return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (AttributeError, ValueError, OSError):
        return 4 * 2**30
