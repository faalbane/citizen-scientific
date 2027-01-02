"""Counting what happens in a hub, for the operator's monitoring.

Several processes may serve one hub. Each of them counts in a row of its own, so nobody waits for anybody, and whoever is
asked adds up the rows. They lie in one small file that all processes have mapped into their memory. A process that takes the
place of one that died goes on with its row, so no number ever goes back while the hub runs.

What can be counted is fixed here. Nothing that a stranger sends can add to it, such as a path that does not exist.
"""

from __future__ import annotations

import mmap
import os
import threading
import time
from bisect import bisect_left
from pathlib import Path
from typing import Final, Literal, get_args

# What a request is about. Everybody who is not known here counts as "other".
Kind = Literal[
    "register",
    "lease",
    "heartbeat",
    "release",
    "result",
    "upload",
    "checkpoint",
    "proof",
    "file",
    "supply",
    "submit",
    "cancel",
    "read",
    "page",
    "health",
    "other",
]
KINDS: Final[tuple[Kind, ...]] = get_args(Kind)
STATUSES: Final = (200, 206, 304, 400, 401, 403, 404, 405, 408, 409, 410, 413, 416, 429, 499, 500, 503, 507)
OTHER_STATUS: Final = 0  # one that is not in the list
SECONDS: Final = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
Event = Literal["rejected"]
EVENTS: Final[tuple[Event, ...]] = get_args(Event)

# Method, first word and the word that says more, as in POST /v1/leases/ID/result.
_ABOUT: Final[dict[tuple[str, str, str], Kind]] = {
    ("POST", "workers", ""): "register",
    ("POST", "leases", ""): "lease",
    ("POST", "leases", "heartbeat"): "heartbeat",
    ("POST", "heartbeat", ""): "heartbeat",
    ("POST", "leases", "release"): "release",
    ("POST", "leases", "result"): "result",
    ("PUT", "leases", "outputs"): "upload",
    ("GET", "log", "checkpoint"): "checkpoint",
    ("GET", "log", "consistency"): "proof",
    ("GET", "log", "inclusion"): "proof",
    ("GET", "blobs", ""): "file",
    ("PUT", "blobs", ""): "supply",
    ("POST", "runs", ""): "submit",
    ("POST", "runs", "cancel"): "cancel",
}


def kind_of(method: str, path: str) -> Kind:
    """What a request is about, whether or not such a thing exists."""
    if path == "/healthz":
        return "health"
    if method == "GET" and (path == "/" or path.startswith("/static/")):
        return "page"
    _, version, thing, which, action = (*path.split("/", 5), "", "", "", "")[:5]
    if version != "v1":
        return "other"
    usual: Kind = "read" if method == "GET" and thing in ("hub", "stats", "runs", "workers", "log") else "other"
    return _ABOUT.get((method, thing, which if thing == "log" else action), usual)


class Histogram:
    """Where the numbers of one distribution are in a row: how many fell into every bucket, and their sum."""

    WIDTH: Final = len(SECONDS) + 2

    def __init__(self, at: int) -> None:
        self.buckets = range(at, at + len(SECONDS) + 1)  # the last one has everything that took even longer
        self.sum = at + len(SECONDS) + 1


class Meter:
    """The numbers of one process, and the sums of all.

    Without a file, this is the only process. With one, the process that starts the others makes it first, with ``create`` and
    room for all ``rows``, and everybody else joins with a row of their own.
    """

    # Who writes where in a row. All processes of a hub run the same code, so they agree.
    _REQUESTS: Final = 0
    _DURATIONS: Final = _REQUESTS + len(KINDS) * (len(STATUSES) + 1)
    _WRITES: Final = _DURATIONS + len(KINDS) * Histogram.WIDTH
    _EVENTS: Final = _WRITES + 2 * Histogram.WIDTH
    _PROCESSOR: Final = _EVENTS + len(EVENTS)
    WIDTH: Final = _PROCESSOR + 2

    def __init__(self, file: Path | None = None, *, row: int = 0, rows: int = 1, create: bool = False) -> None:
        if not 0 <= row < rows:
            raise ValueError("there is no such row")
        size = 8 * self.WIDTH * rows
        if file is None:
            self._map = mmap.mmap(-1, size)
        else:
            if create:
                # A new file, because a process of the hub that ran before may still hold the old one.
                file.unlink(missing_ok=True)
                with file.open("xb") as handle:
                    handle.truncate(size)
            with file.open("r+b") as handle:
                self._map = mmap.mmap(handle.fileno(), size)
        self._cells = memoryview(self._map).cast("d")
        self._row = self._cells[row * self.WIDTH : (row + 1) * self.WIDTH]
        self._rows = rows
        self._lock = threading.Lock()
        self._measured_at = 0.0
        self._spent_before = (self._row[self._PROCESSOR], self._row[self._PROCESSOR + 1])

    # --- counting --------------------------------------------------------------------------------------

    def request(self, kind: Kind, status: int, seconds: float) -> None:
        """An answer has begun, ``seconds`` after the request did."""
        number = KINDS.index(kind)
        which = STATUSES.index(status) if status in STATUSES else len(STATUSES)
        with self._lock:
            self._row[self._REQUESTS + number * (len(STATUSES) + 1) + which] += 1
            self._observe(Histogram(self._DURATIONS + number * Histogram.WIDTH), seconds)
        if time.monotonic() - self._measured_at > 1:
            self.measure()

    def wrote(self, waited: float, held: float) -> None:
        """A change of the database is complete. It had to wait for others, and then others had to wait for it."""
        with self._lock:
            self._observe(Histogram(self._WRITES), waited)
            self._observe(Histogram(self._WRITES + Histogram.WIDTH), held)

    def count(self, event: Event, times: int = 1) -> None:
        with self._lock:
            self._row[self._EVENTS + EVENTS.index(event)] += times

    def measure(self) -> None:
        """Note how much processor time this process and the ones it has started have taken."""
        self._measured_at = time.monotonic()
        spent = os.times()
        own, others = self._spent_before
        with self._lock:
            self._row[self._PROCESSOR] = own + spent.user + spent.system
            self._row[self._PROCESSOR + 1] = others + spent.children_user + spent.children_system

    def _observe(self, where: Histogram, seconds: float) -> None:
        self._row[where.buckets[bisect_left(SECONDS, seconds)]] += 1
        self._row[where.sum] += seconds

    def close(self) -> None:
        """Let go of the file. Windows deletes none that somebody has mapped."""
        self._row.release()
        self._cells.release()
        self._map.close()

    # --- reading ---------------------------------------------------------------------------------------

    def sums(self) -> Sums:
        """All rows together."""
        self.measure()
        rows = [self._cells[row * self.WIDTH : (row + 1) * self.WIDTH].tolist() for row in range(self._rows)]
        return Sums([sum(cells) for cells in zip(*rows, strict=True)])


class Sums:
    """What all processes have counted together, with names."""

    def __init__(self, cells: list[float]) -> None:
        self._cells = cells

    def requests(self) -> dict[tuple[Kind, int], int]:
        """How many, for every kind and every status."""
        statuses = (*STATUSES, OTHER_STATUS)
        found = {}
        for number, kind in enumerate(KINDS):
            for which, status in enumerate(statuses):
                found[kind, status] = int(self._cells[Meter._REQUESTS + number * len(statuses) + which])
        return found

    def durations(self, kind: Kind) -> tuple[list[int], float]:
        """How many answers fell into every bucket, and how long they took together."""
        return self._distribution(Histogram(Meter._DURATIONS + KINDS.index(kind) * Histogram.WIDTH))

    def waited(self) -> tuple[list[int], float]:
        return self._distribution(Histogram(Meter._WRITES))

    def held(self) -> tuple[list[int], float]:
        return self._distribution(Histogram(Meter._WRITES + Histogram.WIDTH))

    def events(self, event: Event) -> int:
        return int(self._cells[Meter._EVENTS + EVENTS.index(event)])

    def processor_seconds(self) -> tuple[float, float]:
        """Of the hub's own processes, and of those in which it executed tasks."""
        return self._cells[Meter._PROCESSOR], self._cells[Meter._PROCESSOR + 1]

    def _distribution(self, where: Histogram) -> tuple[list[int], float]:
        return [int(self._cells[cell]) for cell in where.buckets], self._cells[where.sum]
