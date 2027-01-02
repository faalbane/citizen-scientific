"""What the operator's monitoring wants to know, in the text format of Prometheus, on a listener of its own.

Nothing here names anybody: no address, no key, no name of a volunteer. Even so it belongs to the operator alone, because it
says how busy the referee is, and with that, when a lie would be found late.

What happens is counted where it happens, see :mod:`csci.hub.meter`. What there is, such as tasks that wait, comes from the
database. That is read again only after a while, however often somebody asks, by queries that do not grow with the number of
results, except for one: how many tasks there are in every state.
"""

from __future__ import annotations

import logging
import shutil
import socket
import threading
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import TCPServer
from typing import Any, Final, Literal

from csci import __version__
from csci.hub.core import Hub
from csci.hub.db import SCHEMA_VERSION
from csci.hub.meter import KINDS, SECONDS, Meter, Sums, kind_of
from csci.hub.state import RECENTLY_SEEN_SECONDS
from csci.runtime.abi import RUNTIME_ID

log = logging.getLogger("csci.metrics")

FRESH_SECONDS: Final = 10.0
PATIENCE_SECONDS: Final = 5.0  # with somebody who connects and says nothing
CONTENT_TYPE: Final = "text/plain; version=0.0.4; charset=utf-8"
BACKUP_STAMP: Final = "last-backup"  # touched whenever `csci hub backup` has made and checked one

Scope = Any
Message = Any
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
App = Callable[[Scope, Receive, Send], Awaitable[None]]
Pairs = tuple[tuple[str, object], ...]  # the labels of a number


# --- what happens ---------------------------------------------------------------------------------------


class Observed:
    """An ASGI application whose answers are counted and timed."""

    def __init__(self, app: App, meter: Meter) -> None:
        self.app = app
        self._meter = meter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        began = time.perf_counter()

        async def answer(message: Message) -> None:
            # When the answer begins. How long the rest takes depends on the caller's connection, not on this hub.
            if message["type"] == "http.response.start":
                kind = kind_of(scope["method"], scope["path"])
                self._meter.request(kind, message["status"], time.perf_counter() - began)
            await send(message)

        await self.app(scope, receive, answer)


# --- what there is --------------------------------------------------------------------------------------


class Page:
    """Everything that can be measured about a hub, as text."""

    def __init__(self, hub: Hub, health: Callable[[], dict[str, Any]]) -> None:
        self._hub = hub
        self._health = health
        self._lock = threading.Lock()
        self._text = ""
        self._written_at = -FRESH_SECONDS
        self._entries: dict[str, int] = {}
        self._entries_seen = 0

    def text(self) -> str:
        with self._lock:
            if time.monotonic() - self._written_at >= FRESH_SECONDS:
                self._text = "".join(self._lines())
                self._written_at = time.monotonic()
            return self._text

    def _lines(self) -> Iterator[str]:
        yield from _counted(self._hub.meter.sums())
        yield from self._from_health()
        yield from self._from_files()
        yield from self._from_database()

    def _from_health(self) -> Iterator[str]:
        checks = self._health()["checks"]
        about = "What /healthz checks, 1 if it is fine. If one is not, results stop being decided."
        yield from _metric("health", "gauge", about, {(("check", name),): fine for name, fine in checks.items()})

    def _from_files(self) -> Iterator[str]:
        root, config = self._hub.root, self._hub.config
        build = (("version", __version__), ("runtime", RUNTIME_ID), ("schema", SCHEMA_VERSION))
        yield from _metric("info", "gauge", "The version of csci that serves this hub.", {build: 1})
        yield from _metric("disk_free_bytes", "gauge", "What is left where the hub is.", shutil.disk_usage(root).free)
        yield from _metric(
            "disk_reserve_bytes", "gauge", "With less than this, the hub hands out no work.", config.min_free_bytes
        )
        yield from _metric(
            "database_bytes",
            "gauge",
            "The size of the database with its write-ahead log.",
            sum(_size(root / name) for name in ("hub.db", "hub.db-wal")),
        )
        yield from _metric("referee_cores", "gauge", "How many tasks the hub checks at a time.", config.referee_cores)
        if (made := _changed_at(root / BACKUP_STAMP)) is not None:
            yield from _metric("backup_timestamp_seconds", "gauge", "When the newest backup was complete.", made)

    def _from_database(self) -> Iterator[str]:
        hub, now = self._hub, self._hub.now()
        with hub.db.read() as tx:

            def one(query: str, *bind: object) -> Any:
                return tx.execute(query, bind).fetchone()[0]

            # The largest of these queries reads one index from end to end. Nobody has to wait for it.
            tasks = dict(tx.execute("SELECT state, count(*) FROM jobs GROUP BY state").fetchall())
            runs = dict(tx.execute("SELECT state, count(*) FROM runs GROUP BY state").fetchall())
            reviews = tx.execute(
                "SELECT review, count(*), min(changed_at) FROM jobs WHERE state = 'review' GROUP BY review"
            ).fetchall()
            accepted_at = one("SELECT max(changed_at) FROM jobs WHERE state = 'accepted'")
            audits, doubted = one("SELECT count(*) FROM audits"), one("SELECT count(*) FROM audits WHERE priority >= 2")
            oldest_audit = one("SELECT min(not_before) FROM audits")
            volunteers = one("SELECT count(*) FROM workers")
            active = one("SELECT count(*) FROM workers WHERE seen_at > ?", now - RECENTLY_SEEN_SECONDS)
            overruled = one("SELECT count(*) FROM workers WHERE overruled_at > ?", now - 86400)
            leases = one("SELECT count(*) FROM leases WHERE state = 'active'")
            size = hub.log.size(tx)
            for kind, count in tx.execute(
                "SELECT kind, count(*) FROM log WHERE idx >= ? AND idx < ? GROUP BY kind", (self._entries_seen, size)
            ):
                self._entries[kind] = self._entries.get(kind, 0) + count
            self._entries_seen = size

        states = ("open", "review", "accepted", "failed", "cancelled")
        yield from _metric("tasks", "gauge", "Different tasks, by state.", _by("state", tasks, states))
        states = ("running", "succeeded", "failed", "cancelled", "retracted")
        yield from _metric("runs", "gauge", "Computations, by state.", _by("state", runs, states))
        yield from _metric("volunteers", "gauge", "Everybody who ever registered.", volunteers)
        yield from _metric("volunteers_active", "gauge", "Volunteers who were here within ten minutes.", active)
        yield from _metric("volunteers_overruled", "gauge", "Volunteers found wrong within a day.", overruled)
        yield from _metric("leases", "gauge", "Tasks that volunteers are working on, counting every copy.", leases)
        kinds = ("check", "audit", "dispute", "operator")
        waiting = {row[0]: row[1] for row in reviews}
        yield from _metric(
            "reviews_waiting",
            "gauge",
            "Tasks that cannot go on before the hub has executed something, or the operator has decided.",
            _by("reason", waiting, kinds),
        )
        yield from _metric(
            "review_oldest_seconds",
            "gauge",
            "How long the first of them has been waiting.",
            _by("reason", {row[0]: max(0.0, now - row[2]) for row in reviews}, kinds),
        )
        yield from _metric("audits_waiting", "gauge", "Accepted results that the hub still has to check.", audits)
        yield from _metric("audits_doubted", "gauge", "Of these, those that somebody vouched for who lied.", doubted)
        yield from _metric(
            "audit_oldest_seconds",
            "gauge",
            "How long the first of them has been waiting.",
            0.0 if oldest_audit is None else max(0.0, now - oldest_audit),
        )
        if accepted_at is not None:
            about = "When the hub last settled a task."
            yield from _metric("last_accepted_timestamp_seconds", "gauge", about, accepted_at)
        entries = _by("kind", self._entries, ("run", "accept", "audit", "retract"))
        yield from _metric("log_entries_total", "counter", "Entries of the public log, by kind.", entries)


def _counted(sums: Sums) -> Iterator[str]:
    requests: dict[Pairs, float] = {
        (("kind", kind), ("status", status or "other")): count
        for (kind, status), count in sums.requests().items()
        if count or status in (200, 500)  # from the beginning, so that the first failure is an increase
    }
    yield from _metric("requests_total", "counter", "Requests answered.", requests)
    durations: dict[Pairs, tuple[list[int], float]] = {(("kind", kind),): sums.durations(kind) for kind in KINDS}
    yield from _histogram("request_seconds", "From the first byte of a request to that of its answer.", durations)
    yield from _histogram("write_wait_seconds", "How long changes waited for others.", {(): sums.waited()})
    yield from _histogram("write_seconds", "How long a change kept others waiting.", {(): sums.held()})
    about = "Results that volunteers handed in and that turned out to be wrong."
    yield from _metric("results_rejected_total", "counter", about, sums.events("rejected"))
    own, checks = sums.processor_seconds()
    yield from _metric(
        "processor_seconds_total",
        "counter",
        "Processor time, for serving the hub and for executing tasks to check them.",
        {(("what", "hub"),): own, (("what", "checks"),): checks},
    )


# --- how it is written ----------------------------------------------------------------------------------


def _by(label: str, found: Mapping[str, float], always: tuple[str, ...]) -> dict[Pairs, float]:
    """One number for every value of a label, also for those that are not there. What is missing cannot be watched."""
    return {((label, name),): found.get(name, 0) for name in dict.fromkeys((*always, *found))}


def _metric(
    name: str, kind: Literal["gauge", "counter"], about: str, values: float | Mapping[Pairs, float]
) -> Iterator[str]:
    yield f"# HELP csci_{name} {about}\n# TYPE csci_{name} {kind}\n"
    for labels, value in (values if isinstance(values, Mapping) else {(): values}).items():
        yield f"csci_{name}{_labels(labels)} {_number(value)}\n"


def _histogram(name: str, about: str, found: Mapping[Pairs, tuple[list[int], float]]) -> Iterator[str]:
    yield f"# HELP csci_{name} {about}\n# TYPE csci_{name} histogram\n"
    for labels, (buckets, total) in found.items():
        count = 0
        for limit, more in zip((*SECONDS, "+Inf"), buckets, strict=True):
            count += more
            yield f"csci_{name}_bucket{_labels((*labels, ('le', limit)))} {count}\n"
        yield f"csci_{name}_sum{_labels(labels)} {_number(total)}\ncsci_{name}_count{_labels(labels)} {count}\n"


def _labels(pairs: Pairs) -> str:
    if not pairs:
        return ""
    return "{" + ",".join(f'{name}="{value}"' for name, value in pairs) + "}"


def _number(value: float) -> str:
    return str(int(value)) if value == int(value) else repr(float(value))


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _changed_at(path: Path) -> float | None:
    try:
        return path.stat().st_mtime
    except FileNotFoundError:
        return None


# --- the listener ---------------------------------------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    timeout = PATIENCE_SECONDS
    page: Page

    def do_GET(self) -> None:
        if self.path.split("?")[0] != "/metrics":
            self._answer(404, "The numbers are at /metrics.\n")
            return
        try:
            self._answer(200, self.page.text())
        except Exception:
            log.exception("cannot measure the hub")
            self._answer(500, "The hub cannot be measured. Its log says why.\n")

    def _answer(self, status: int, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", CONTENT_TYPE)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self) -> str:
        return "csci"

    def log_message(self, format: str, *args: object) -> None:
        """Nobody wants to read a line every fifteen seconds."""


class _Server(HTTPServer):
    def server_bind(self) -> None:
        TCPServer.server_bind(self)  # HTTPServer also asks the name service for our name, which can take long

    def handle_error(self, request: object, client_address: object) -> None:
        log.debug("somebody who asked for the numbers went away", exc_info=True)


class Listener:
    """Answers GET /metrics, one caller at a time. Not for the public."""

    def __init__(self, page: Page, host: str, port: int) -> None:
        handler = type("Handler", (_Handler,), {"page": page})
        family = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][0]
        server = type("Server", (_Server,), {"address_family": family})
        self._server: HTTPServer = server((host, port), handler)
        self._thread = threading.Thread(target=self._server.serve_forever, name="csci-metrics", daemon=True)

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        if self._thread.is_alive():
            self._server.shutdown()
            self._thread.join(10)
        self._server.server_close()
