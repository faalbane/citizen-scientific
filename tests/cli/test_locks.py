from __future__ import annotations

from pathlib import Path

import pytest

from csci.cli.locks import directory_of_our_own, held


def test_a_lock_is_held_once(tmp_path: Path) -> None:
    for _ in range(2):  # and again after it was released
        with held(tmp_path / "lock"), pytest.raises(OSError, match=""), held(tmp_path / "lock"):
            pass


def test_two_harnesses_do_not_share_files(tmp_path: Path) -> None:
    """Each deletes what it no longer needs. That was what the other one was about to read, and tasks were given back."""
    with directory_of_our_own(tmp_path) as first, directory_of_our_own(tmp_path) as second:
        assert (first.name, second.name) == ("work-1", "work-2")
        for directory in (first, second):
            (directory / "blobs").mkdir()
    assert (first / "blobs").exists(), "for the next time"
    assert not (second / "blobs").exists(), "that may never come for this one"
    with directory_of_our_own(tmp_path) as again:
        assert again == first


def test_what_goes_wrong_inside_is_not_taken_for_a_lock(tmp_path: Path) -> None:
    with pytest.raises(PermissionError, match="mine"), directory_of_our_own(tmp_path):
        raise PermissionError("mine")
    assert [entry.name for entry in tmp_path.iterdir()] == ["work-1"]
