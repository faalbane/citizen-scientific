"""Where csci keeps things on this computer."""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

_T = TypeVar("_T")

# Windows refuses to replace or to move a file while anybody has it open, such as another csci or a virus scanner, and to open
# one that is just being replaced. All of that passes within moments. Elsewhere, no permission means no permission.
BUSY_SECONDS = 2.0 if os.name == "nt" else 0.0


def patiently(action: Callable[[], _T]) -> _T:
    """Open or replace a file that others use as well."""
    deadline = time.monotonic() + BUSY_SECONDS
    while True:
        try:
            return action()
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
        time.sleep(0.01)


def _base(environment: str, unix: str, macos: str, windows: str, windows_default: str) -> Path:
    """The per-user directory this operating system reserves for a kind of file."""
    if sys.platform == "win32":
        return Path(os.environ.get(windows) or Path.home() / "AppData" / windows_default)
    if sys.platform == "darwin":
        return Path.home() / "Library" / macos
    return Path(os.environ.get(environment) or Path.home() / unix)


def config_dir() -> Path:
    """Identity and pinned hub keys. Worth backing up. Override with ``CSCI_HOME``."""
    if chosen := os.environ.get("CSCI_HOME"):
        return Path(chosen)
    return _base("XDG_CONFIG_HOME", ".config", "Application Support", "APPDATA", "Roaming") / "csci"


def cache_dir() -> Path:
    """Downloads and compiled kernels. Safe to delete at any time. Override with ``CSCI_CACHE_DIR``."""
    if chosen := os.environ.get("CSCI_CACHE_DIR"):
        return Path(chosen)
    return _base("XDG_CACHE_HOME", ".cache", "Caches", "LOCALAPPDATA", "Local") / "csci" / "cache"


def identity_file() -> Path:
    return config_dir() / "identity.pem"
