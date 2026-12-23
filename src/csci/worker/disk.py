"""Staying within the disk space that a volunteer offers.

Half of it is for the files that running tasks need. A quarter is for compiled kernels, an eighth for files that later tasks may
need again, and an eighth for results on their way into that.

Every task reserves the space for all its files at once, before the first one is downloaded. So no two tasks can ever wait for
each other. A file that several tasks need counts once and arrives once.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable, Collection, Mapping
from typing import Final

from csci.blobs import BlobStore, on_disk

COMPILED_SHARE: Final = 4  # one part in so many


class Shelf:
    """The files of running tasks, and some more. May be used from several threads, but by one harness only."""

    def __init__(self, store: BlobStore, max_bytes: int, slots: int) -> None:
        self.max_input_bytes = max_bytes // 2
        self._max_kept_bytes = max_bytes // 8
        self._max_result_bytes = max_bytes // 8 // slots
        self._store = store
        self._changed = (
            threading.Condition()
        )  # its lock protects everything below, and the store while files are deleted
        self._held: dict[str, Mapping[str, int]] = {}  # task -> its files and their sizes
        self._used_bytes = 0
        self._line: list[str] = []  # tasks that wait for room
        self._arriving: set[str] = set()

    def reserve(self, task: str, sizes: Mapping[str, int], cancelled: Callable[[], bool] = lambda: False) -> bool:
        """Hold the files ``sizes``, digests with the size of each, for ``task`` until :meth:`release`.

        Waits until there is room. First come, first served, but those go ahead that need none, because others hold the same
        files. Together the files must not be larger than ``max_input_bytes``. Returns False if ``cancelled`` meanwhile.
        """
        with self._changed:
            self._line.append(task)
            try:
                while not cancelled():
                    more = sum(on_disk(size) for digest, size in sizes.items() if not self._is_held(digest))
                    if more == 0 or (self._line[0] == task and self._used_bytes + more <= self.max_input_bytes):
                        self._held[task] = sizes
                        self._used_bytes += more
                        return True
                    self._changed.wait(1.0)
                return False
            finally:
                self._line.remove(task)
                self._changed.notify_all()

    def _is_held(self, digest: str) -> bool:
        return any(digest in files for files in self._held.values())

    def fetch(self, digest: str, download: Callable[[], None], cancelled: Callable[[], bool] = lambda: False) -> None:
        """Have a reserved file in the store. ``download`` puts it there. Nobody else downloads the same file meanwhile."""
        with self._changed:
            while digest in self._arriving:
                if cancelled():
                    return
                self._changed.wait(1.0)
            if digest in self._store:
                return
            self._arriving.add(digest)
        try:
            download()
        finally:
            with self._changed:
                self._arriving.discard(digest)
                self._changed.notify_all()

    def release(self, task: str) -> None:
        """``task`` needs its files no longer. Delete what is not worth keeping."""
        with self._changed:  # throughout, so that no task can come to rely on a file that is about to be deleted
            for digest, size in self._held.pop(task, {}).items():
                if not self._is_held(digest):
                    self._used_bytes -= on_disk(size)
            self._trim()
            self._changed.notify_all()

    def tidy(self) -> None:
        """Delete what an earlier harness has left behind, perhaps with a higher limit, or in the middle of a download."""
        with self._changed:
            self._store.sweep(0)
            self._trim()

    def _trim(self) -> None:
        with contextlib.suppress(OSError):
            self._store.trim(self._max_kept_bytes, keep={digest for files in self._held.values() for digest in files})

    def keep(self, results: Collection[bytes]) -> None:
        """Store the results of a task, which are often what the next one needs. Large ones are not worth it."""
        if sum(on_disk(len(data)) for data in results) <= self._max_result_bytes:
            with contextlib.suppress(OSError):
                for data in results:
                    self._store.put(data)
