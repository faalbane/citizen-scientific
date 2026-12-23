from __future__ import annotations

import sys
from pathlib import Path

import pytest

from csci import paths


def test_every_system_keeps_its_customs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("CSCI_HOME", "CSCI_CACHE_DIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "APPDATA", "LOCALAPPDATA"):
        monkeypatch.delenv(name, raising=False)

    def on(platform: str) -> tuple[Path, Path]:
        monkeypatch.setattr(sys, "platform", platform)
        return paths.config_dir(), paths.cache_dir()

    home = Path.home()
    assert on("linux") == (home / ".config" / "csci", home / ".cache" / "csci" / "cache")
    assert on("darwin") == (home / "Library/Application Support/csci", home / "Library/Caches/csci/cache")
    assert on("win32") == (home / "AppData/Roaming/csci", home / "AppData/Local/csci/cache")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "x"))
    assert on("linux")[1] == tmp_path / "x" / "csci" / "cache"
    monkeypatch.setenv("CSCI_HOME", str(tmp_path / "h"))
    monkeypatch.setenv("CSCI_CACHE_DIR", str(tmp_path / "c"))
    assert on("linux") == on("darwin") == on("win32") == (tmp_path / "h", tmp_path / "c")
    assert paths.identity_file() == tmp_path / "h" / "identity.pem"


def test_patience_with_files_that_others_have_open(monkeypatch: pytest.MonkeyPatch) -> None:
    refusals = [PermissionError("somebody has it open")] * 3

    def action() -> str:
        if refusals:
            raise refusals.pop()
        return "done"

    monkeypatch.setattr(paths, "BUSY_SECONDS", 10.0)
    assert paths.patiently(action) == "done"
    refusals += [PermissionError("this is not ours")] * 1000
    monkeypatch.setattr(paths, "BUSY_SECONDS", 0.05)
    with pytest.raises(PermissionError, match="not ours"):
        paths.patiently(action)
