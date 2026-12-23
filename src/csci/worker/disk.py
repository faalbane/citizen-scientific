"""Staying within the disk space that a volunteer offers.

Half of it is for the files that running tasks need. A quarter is for compiled kernels, an eighth for files that later tasks may
need again, and an eighth for results on their way into that. A file that several tasks need counts once and arrives once.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable, Collection
from functools import partial
from typing import Final

from csci.blobs import BlobStore

COMPILED_SHARE: Final = 4  # one part in so many

Announce = Callable[[int], None]


class NoRoom(Exception):
    """The files of other tasks leave no room for this one's, and none of them will be done soon."""


class _Full(Exception):
    """There is no room for this file at the moment."""

    def __init__(self, size: int) -> None:
        super().__init__(size)
        self.size = size


class Shelf:
    """The files of running tasks, and some more. May be used from several threads."""

    def __init__(self, store: BlobStore, max_bytes: int, slots: int) -> None:
        self.max_input_bytes = max_bytes // 2
        self._max_kept_bytes = max_bytes // 8
        self._max_result_bytes = max_bytes // 8 // slots
        self._store = store
        self._changed = (
            threading.Condition()
        )  # its lock protects everything below, and the store while files are deleted
        self._arriving: set[str] = set()
        self._sizes: dict[str, int] = {}  # of all files that a task holds
        self._used_bytes = 0
        self._files: dict[str, set[str]] = {}  # task -> what it holds
        self._waiting: set[str] = set()  # tasks

    def obtain(
        self,
        task: str,
        digest: str,
        download: Callable[[Announce], None],
        cancelled: Callable[[], bool] = lambda: False,
    ) -> int:
        """Get the file ``digest`` for ``task`` and keep it until :meth:`release`. Returns its size.

        ``download`` puts it into the store. It has to call its argument with the size as soon as it knows it, and to let the
        exception pass that this may raise. Nobody else downloads the same file in the meantime.
        """
        while True:
            with self._changed:
                # Whoever holds nothing yet stands behind those who wait for room. Otherwise it would take what they need, wait
                # as well, and give up in the end.
                while ((self._waiting and task not in self._files) or digest in self._arriving) and not cancelled():
                    self._changed.wait(1.0)
                if digest in self._store:
                    size = self._store.size(digest)
                    if self._fits(digest, size):
                        return self._hold(task, digest, size)
                    self._wait_for_room(task, digest, size, cancelled)
                    continue  # it may have been deleted while we waited
                self._arriving.add(digest)
            try:
                download(partial(self._announced, task, digest))
                size = self._store.size(digest)
                self._announced(task, digest, size)
                return size
            except _Full as full:
                size = full.size
            finally:
                with self._changed:
                    self._arriving.discard(digest)
                    self._changed.notify_all()
            with self._changed:
                self._wait_for_room(task, digest, size, cancelled)

    def _announced(self, task: str, digest: str, size: int) -> None:
        with self._changed:
            if not self._fits(digest, size):
                raise _Full(size)
            self._hold(task, digest, size)

    def _fits(self, digest: str, size: int) -> bool:
        return self._used_bytes - self._sizes.get(digest, 0) + size <= self.max_input_bytes

    def _hold(self, task: str, digest: str, size: int) -> int:
        self._used_bytes += size - self._sizes.get(digest, 0)
        self._sizes[digest] = size
        self._files.setdefault(task, set()).add(digest)
        return size

    def _wait_for_room(self, task: str, digest: str, size: int, cancelled: Callable[[], bool]) -> None:
        """Wait until other tasks are done, and reserve the space. If they all wait as well, somebody has to give up."""
        self._waiting.add(task)
        try:
            while not self._fits(digest, size):
                if cancelled() or not self._files.keys() - self._waiting:
                    raise NoRoom
                self._changed.wait(1.0)
            self._hold(task, digest, size)
        finally:
            self._waiting.discard(task)

    def release(self, task: str) -> None:
        """``task`` needs its files no longer. Delete what is not worth keeping."""
        with self._changed:  # throughout, so that no task can come to rely on a file that is about to be deleted
            for digest in self._files.pop(task, set()):
                if not any(digest in files for files in self._files.values()):
                    self._used_bytes -= self._sizes.pop(digest)
            self._trim()
            self._changed.notify_all()

    def tidy(self) -> None:
        """Delete what an earlier harness, perhaps with a higher limit, has left behind."""
        with self._changed:
            self._trim()

    def _trim(self) -> None:
        with contextlib.suppress(OSError):
            self._store.trim(self._max_kept_bytes, keep=self._sizes.keys())

    def keep(self, results: Collection[bytes]) -> None:
        """Store the results of a task, which are often what the next one needs. Large ones are not worth it."""
        if sum(map(len, results)) <= self._max_result_bytes:
            with contextlib.suppress(OSError):
                for data in results:
                    self._store.put(data)
