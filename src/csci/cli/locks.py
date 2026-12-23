"""Files that only one process at a time can hold. The system releases them when it ends, however it ends."""

from __future__ import annotations

import itertools
import shutil
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path


@contextmanager
def held(path: Path) -> Iterator[None]:
    """Hold the lock file ``path``, or raise OSError if another process does. There is never a stale one to delete."""
    with path.open("a+b") as handle:
        if sys.platform == "win32":
            import msvcrt  # noqa: PLC0415 - Windows only

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl  # noqa: PLC0415 - POSIX only

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


@contextmanager
def directory_of_our_own(parent: Path) -> Iterator[Path]:
    """A directory below ``parent`` that no other process uses at the same time, and that the next one finds again.

    Two harnesses on one computer, perhaps for two hubs, would otherwise delete each other's files, because each of them keeps
    to its own limit.
    """
    for number in itertools.count(1):
        directory = parent / f"work-{number}"
        directory.mkdir(parents=True, exist_ok=True)
        with ExitStack() as stack:
            try:
                stack.enter_context(held(directory / "lock"))
            except (BlockingIOError, PermissionError):  # taken; Windows says the latter
                continue
            try:
                yield directory
            finally:
                if number > 1:  # it may take long until there is a second one again
                    shutil.rmtree(directory / "blobs", ignore_errors=True)
            return
