"""Where csci keeps things on this computer."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _home(variable: str, linux: str, macos: str, windows: str) -> Path:
    if override := os.environ.get(variable):
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ.get(windows, Path.home())) / "csci"
    if sys.platform == "darwin":
        return Path.home() / "Library" / macos / "csci"
    base = os.environ.get("XDG_CONFIG_HOME" if linux == ".config" else "XDG_CACHE_HOME")
    return (Path(base) if base else Path.home() / linux) / "csci"


def config_dir() -> Path:
    """Identity and pinned hub keys. Worth backing up. Override with ``CSCI_HOME``."""
    return _home("CSCI_HOME", ".config", "Application Support", "APPDATA")


def cache_dir() -> Path:
    """Downloads and compiled kernels. Safe to delete at any time. Override with ``CSCI_CACHE_DIR``."""
    return _home("CSCI_CACHE_DIR", ".cache", "Caches", "LOCALAPPDATA")


def identity_file() -> Path:
    return config_dir() / "identity.pem"
