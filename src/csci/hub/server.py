"""Run a hub: the HTTP server plus the threads that keep it moving."""

from __future__ import annotations

import contextlib
import logging
import shutil
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Final

import uvicorn

from csci.hub.app import create_app
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.metrics import Listener, Observed, Page
from csci.hub.referee import Referee

log = logging.getLogger("csci.hub")

TICK_SECONDS: Final = 1.0
GARBAGE_SECONDS: Final = 3600.0
STALE_SECONDS: Final = 60.0
MAX_CONNECTIONS: Final = 2000
MAX_FILES: Final = 3 * MAX_CONNECTIONS  # a connection, the file it is sending, and room for everything else
GRACE_SECONDS: Final = 5  # for requests that are still being answered when the hub is told to stop


class Service:
    """A hub with its background work."""

    def __init__(self, hub: Hub, *, tick_seconds: float = TICK_SECONDS) -> None:
        self.hub = hub
        self.referee = Referee(hub)
        self._tick_seconds = tick_seconds
        self._stop = threading.Event()
        self._ticked_at = time.monotonic()
        self._threads = [
            threading.Thread(target=self._housekeeping, name="csci-housekeeping", daemon=True),
            # Going through all files can take minutes. Leases must expire meanwhile.
            threading.Thread(target=self._garbage_collection, name="csci-garbage", daemon=True),
        ]
        self.app = Observed(create_app(hub, self.health), hub.meter)

    def start(self) -> None:
        self.hub.wake_up()
        for thread in self._threads:
            thread.start()
        self.referee.start()

    def stop(self) -> None:
        self._stop.set()
        self.referee.stop()
        for thread in self._threads:
            thread.join(10)

    def _housekeeping(self) -> None:
        while not self._stop.wait(self._tick_seconds):
            try:
                self.hub.tick()
                self._ticked_at = time.monotonic()
            except Exception:
                # Reported by /healthz once it has lasted for a minute.
                log.exception("housekeeping failed")

    def _garbage_collection(self) -> None:
        while not self._stop.wait(GARBAGE_SECONDS):
            try:
                log.info("deleted %d unreferenced files", self.hub.collect_garbage(self._stop))
            except Exception:
                log.exception("cannot delete files that are no longer needed")

    def health(self) -> dict[str, Any]:
        """What a monitoring system wants to know. ``ok`` is false if results would stop being decided.

        Anybody can read this. It does not say how many bytes are free: that number would tell a volunteer who has just
        uploaded a result whether somebody else had already uploaded the same one.
        """
        with self.hub.db.read() as tx:
            waiting = tx.execute("SELECT count(*) FROM jobs WHERE state = 'review'").fetchone()[0]
        checks = {
            "housekeeping": time.monotonic() - self._ticked_at < STALE_SECONDS,
            "referee": self.referee.alive,
            "disk": shutil.disk_usage(self.hub.root).free >= self.hub.config.min_free_bytes,
            "operator": not self.hub.needs_operator(),
        }
        return {"ok": all(checks.values()), "checks": checks, "waiting_for_referee": waiting}


def _server(service: Service, host: str, port: int) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            service.app,
            host=host,
            port=port,
            log_level="warning",
            log_config=None,  # where messages go is for the program to say, not for its web server
            access_log=False,
            proxy_headers=False,  # csci resolves the caller itself, from the operator's list of proxies
            server_header=False,
            limit_concurrency=MAX_CONNECTIONS,
            timeout_keep_alive=10,  # longer than clients reuse a connection, or they would write into closing ones
            timeout_graceful_shutdown=GRACE_SECONDS,
        )
    )


def _allow_many_files() -> None:
    """Every connection is an open file. Many systems allow a process 1024 of them unless it asks for more."""
    with contextlib.suppress(ImportError, ValueError, OSError):  # Windows has no such limit
        import resource  # noqa: PLC0415 - POSIX only

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        wanted = MAX_FILES if hard == resource.RLIM_INFINITY else min(hard, MAX_FILES)
        if soft != resource.RLIM_INFINITY and soft < wanted:
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))


def serve(root: Path, host: str, port: int, metrics: tuple[str, int] | None = None) -> None:
    """Run the hub in ``root`` until interrupted. ``metrics`` is where the operator's monitoring finds its numbers."""
    _allow_many_files()
    hub = Hub(root)
    service = Service(hub)
    listener = Listener(Page(hub, service.health), *metrics) if metrics else None
    service.start()
    try:
        if listener is not None:
            listener.start()
        _server(service, host, port).run()
    finally:
        if listener is not None:
            listener.stop()
        service.stop()
        hub.close()


@contextmanager
def background_hub(root: Path, config: HubConfig | None = None, *, port: int = 0) -> Iterator[tuple[Hub, str]]:
    """A hub on this machine for as long as the block runs. Yields (hub, url). For demos and tests."""
    hub = Hub(root, config)
    service = Service(hub, tick_seconds=0.2)
    server = _server(service, "127.0.0.1", port)
    thread = threading.Thread(target=server.run, name="csci-http", daemon=True)
    service.start()
    thread.start()
    try:
        while not server.started:
            if not thread.is_alive():
                raise RuntimeError(f"the hub could not listen on port {port}")
            time.sleep(0.01)
        bound = server.servers[0].sockets[0].getsockname()[1]
        yield hub, f"http://127.0.0.1:{bound}"
    finally:
        server.should_exit = True
        thread.join(10)
        service.stop()
        hub.close()
