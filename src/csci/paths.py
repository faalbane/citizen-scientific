"""Where csci keeps things on this computer."""

from __future__ import annotations

import os
import sys
from pathlib import Path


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
