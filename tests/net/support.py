"""Ways to talk to a hub, and to a harness, that no honest program would use.

``Wire`` runs a hub's real HTTP application without a socket. Tests decide what arrives, piece by piece, and what happens in
between. ``FakeHub`` is the opposite: it holds a hub's key and signs whatever a test wants it to say.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

import httpx

from csci.canonical import canonical_json, digest_bytes, parse_json
from csci.checkpoint import Checkpoint
from csci.client import HubClient, KnownHubs
from csci.hub.app import create_app
from csci.identity import Identity
from csci.merkle import EMPTY_ROOT
from csci.model import Limits, Outcome, QuorumPolicy, Unit
from csci.protocol import LeaseGrant
from csci.runtime.abi import RUNTIME_ID
from csci.runtime.engine import Diagnostics, Execution
from csci.runtime.sandbox import SandboxResult
from csci.transport import (
    H_HUB_SIGNATURE,
    H_IDENTITY,
    H_NONCE,
    Question,
    body_hash,
    new_nonce,
    sign_request,
    sign_response,
    verify_response,
)
from csci.worker.agent import Agent, Event, Options, _Task
from tests.hub.world import World, truth

URL = "http://localhost:1"
Headers = Mapping[str, str] | list[tuple[str, str]]


def eventually(condition: Callable[[], object], what: str = "it", seconds: float = 30) -> None:
    """Wait for another thread to get somewhere."""
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, f"waited {seconds:.0f} s in vain for {what}"
        time.sleep(0.005)


# --- a real hub, driven by hand -------------------------------------------------------------------------


class Answer(NamedTuple):
    status: int
    headers: httpx.Headers
    body: bytes

    @property
    def json(self) -> Any:
        return json.loads(self.body)

    @property
    def error(self) -> str:
        return str(self.json["error"])


Pieces = Iterable[bytes | threading.Event]


class Pending:
    """A request on its way to the application. An event among the pieces of its body holds back the rest until it is set."""

    def __init__(self, pieces: Pieces, *, cut: bool) -> None:
        self._pieces, self._cut, self._over = iter(pieces), cut, False
        self._parts: list[bytes] = []
        self._status, self._headers = 0, httpx.Headers()
        self.asked = False  # whether the application wanted to see any of the body
        self.taken = 0  # and how much of it
        self.future: Any = None

    async def receive(self) -> dict[str, Any]:
        self.asked = True
        if self._over:
            await asyncio.Event().wait()  # the connection stays open, and nothing more comes
        for piece in self._pieces:
            if isinstance(piece, bytes):
                self.taken += len(piece)
                return {"type": "http.request", "body": piece, "more_body": True}
            while not piece.is_set():  # noqa: ASYNC110 - the test sets it from another thread
                await asyncio.sleep(0.005)
        self._over = True
        return {"type": "http.disconnect"} if self._cut else {"type": "http.request", "body": b"", "more_body": False}

    async def send(self, message: Mapping[str, Any]) -> None:
        if message["type"] == "http.response.start":
            self._status, self._headers = message["status"], httpx.Headers(message["headers"])
        else:
            self._parts.append(message.get("body", b""))

    def answer(self, timeout: float = 60) -> Answer:
        self.future.result(timeout)
        return Answer(self._status, self._headers, b"".join(self._parts))


class Wire:
    """A hub's application without a socket. Thread-safe, like the server it stands in for."""

    def __init__(self, world: World, health: Callable[[], dict[str, Any]] = lambda: {"ok": True}) -> None:
        self.world = world
        self._health = health
        self.reconnect()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()

    def reconnect(self) -> None:
        """Serve the world's current hub, for example after ``world.restart()``."""
        self.app = create_app(self.world.hub, self._health)

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(10)

    def headers(self, who: Identity, method: str, path: str, body: bytes = b"{}", *, late: float = 0) -> dict[str, str]:
        """What an honest caller would send along with ``body``."""
        now = int(self.world.clock.time - late)
        return sign_request(who, self.world.hub.id, method, path, body_hash(body), now, new_nonce())

    def begin(
        self,
        method: str,
        path: str,
        body: bytes | Pieces = b"",
        headers: Headers | None = None,
        *,
        cut: bool = False,
        peer: str = "203.0.113.7",
    ) -> Pending:
        """Start a request. With ``cut``, the caller hangs up after the last piece of the body."""
        pending = Pending([body] if isinstance(body, bytes) else body, cut=cut)
        pairs = headers.items() if isinstance(headers, Mapping) else headers or []
        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "query_string": b"",
            "headers": [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in pairs],
            "client": (peer, 50000),
            "server": ("hub.example.org", 80),
        }

        async def call() -> None:
            await self.app(scope, pending.receive, pending.send)

        pending.future = asyncio.run_coroutine_threadsafe(call(), self._loop)
        return pending

    def ask(self, method: str, path: str, body: Any = b"", headers: Headers | None = None, **options: Any) -> Answer:
        return self.begin(method, path, body, headers, **options).answer()

    def signed(self, who: Identity, method: str, path: str, body: bytes = b"{}", **options: Any) -> Answer:
        """A proper request. Whatever the answer says, it must be signed as well."""
        headers = self.headers(who, method, path, body)
        answer = self.ask(method, path, body, headers, **options)
        assert self.is_authentic(answer, method, path, headers), answer
        return answer

    def is_authentic(self, answer: Answer, method: str, path: str, sent: Mapping[str, str]) -> bool:
        question = Question(method, path, sent.get(H_NONCE, ""), sent.get(H_IDENTITY, ""))
        signature = answer.headers.get(H_HUB_SIGNATURE, "")
        return verify_response(self.world.hub.id, question, answer.status, answer.body, signature)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """The wire as the network of an ``httpx`` client."""
        answer = self.ask(request.method, request.url.path, request.read(), dict(request.headers.items()))
        return response(answer.status, answer.body, answer.headers)


def response(status: int, body: bytes | Iterable[bytes], headers: Any = None) -> httpx.Response:
    """An answer that still has to be read, as from a real connection."""
    stream = httpx.ByteStream(body) if isinstance(body, bytes) else _Trickle(body)
    return httpx.Response(status, headers=headers, stream=stream)


class _Trickle(httpx.SyncByteStream):
    def __init__(self, pieces: Iterable[bytes]) -> None:
        self._pieces = pieces

    def __iter__(self) -> Iterator[bytes]:
        yield from self._pieces


# --- a hub that says whatever it is told to -------------------------------------------------------------


class Heard(NamedTuple):
    method: str
    path: str
    message: Any
    headers: httpx.Headers


class FakeHub:
    """Signs anything. See :func:`name_of` for how requests are called.

    ``replies[name]`` holds what comes next: JSON or bytes to sign, a pair of status and JSON to sign, a complete
    :func:`response` from somebody in between, an exception, or a function of the request that gives any of these. When the
    list is empty, ``usual[name]`` counts.
    """

    def __init__(self) -> None:
        self.key = Identity.from_seed(b"h" * 32)
        self.clock: Callable[[], float] = time.time
        self.heard: list[Heard] = []
        self.blobs = {digest_bytes(b"kernel"): b"kernel"}
        self.replies: dict[str, list[Any]] = {}
        empty = Checkpoint(self.key.id, 0, EMPTY_ROOT).sign(self.key).encode()
        self.usual: dict[str, Any] = {
            "hub": lambda _: self.info(),
            "checkpoint": empty,
            "leases": {"leases": [], "retry_after": 1, "waiting": {}, "drained": True},
            "blobs": lambda request: self.blob(request.url.path.rsplit("/", 1)[1]),
        }
        self._lock = threading.Lock()

    def info(self, **changes: Any) -> dict[str, Any]:
        usual = {
            "hub": self.key.id,
            "name": "Fake",
            "version": "0.1.0",
            "runtime": RUNTIME_ID,
            "time": int(self.clock()),
            "registration": "open",
            "heartbeat_seconds": 1,
            "max_fuel": 10**13,
            "max_memory_bytes": 2**31,
        }
        return {**usual, **changes}

    def blob(self, digest: str) -> httpx.Response:
        return response(200, self.blobs[digest]) if digest in self.blobs else response(404, b"")

    def offer(self, *grants: LeaseGrant) -> dict[str, Any]:
        """A lease reply with these tasks, and the true sizes of files for which the grant does not say something else."""
        leases = [grant.to_wire() for grant in grants]
        for lease in leases:
            lease["sizes"] = {name: size or len(self.blobs.get(name, b"")) for name, size in lease["sizes"].items()}
        return {"leases": leases, "retry_after": 0, "waiting": {}, "drained": False}

    def named(self, name: str) -> list[Heard]:
        with self._lock:
            return [heard for heard in self.heard if name_of(heard.path) == name]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        name, body = name_of(request.url.path), request.read()
        message = parse_json(body) if request.method == "POST" else body
        with self._lock:
            self.heard.append(Heard(request.method, request.url.path, message, request.headers))
            queue = self.replies.get(name)
            reply = queue.pop(0) if queue else self.usual.get(name, {})
        if callable(reply) and not isinstance(reply, type):
            reply = reply(request)
        if isinstance(reply, Exception):
            raise reply
        return reply if isinstance(reply, httpx.Response) else self.sign(request, reply)

    def sign(self, request: httpx.Request, reply: Any) -> httpx.Response:
        status, content = reply if isinstance(reply, tuple) else (200, reply)
        body = content if isinstance(content, bytes) else canonical_json(content)
        headers = request.headers
        question = Question(request.method, request.url.path, headers.get(H_NONCE, ""), headers.get(H_IDENTITY, ""))
        return response(status, body, {H_HUB_SIGNATURE: sign_response(self.key, question, status, body)})


def name_of(path: str) -> str:
    """What a request is about: "heartbeat" for ``/v1/leases/0f.../heartbeat``."""
    return [word for word in path.split("/") if word.isalpha()][-1]


def grant(
    number: int = 0, *, lease: str | None = None, policy: Any = None, sizes: dict[str, int] | None = None, **unit: Any
) -> LeaseGrant:
    """A task for a harness: the kernel is ``b"kernel"``, which :class:`FakeHub` can serve."""
    fields = {
        "runtime": RUNTIME_ID,
        "kernel": digest_bytes(b"kernel"),
        "args": [str(number)],
        "limits": Limits(),
        **unit,
    }
    work = Unit(**fields)
    if sizes is None:
        sizes = {
            digest: 6 if digest == digest_bytes(b"kernel") else 0 for digest in (work.kernel, *work.files.values())
        }
    return LeaseGrant(lease=lease or f"{number:032x}", unit=work, policy=policy or QuorumPolicy(), sizes=sizes)


# --- a harness without a sandbox ------------------------------------------------------------------------


def result_of(outcome: Outcome, *outputs: bytes) -> SandboxResult:
    contents = {digest_bytes(data): data for data in (*outputs, b"")}
    named = {name: contents[digest] for name, digest in outcome.outputs.items()}
    return SandboxResult(Execution(outcome, named, Diagnostics(0, (), ())), 0.0)


def honest(unit: Unit) -> SandboxResult:
    outcome, outputs = truth(unit)
    return result_of(outcome, *outputs)


at_work: list[Agent] = []  # stopped after every test, so that one that fails does not keep Python from exiting


class Volunteer(Agent):
    """A real harness that calls ``compute`` where the sandbox would run, and remembers its events."""

    def __init__(
        self,
        client: HubClient,
        identity: Identity,
        directory: Path,
        compute: Callable[[_Task], SandboxResult] = lambda task: honest(task.grant.unit),
        **options: Any,
    ) -> None:
        self.events: list[Event] = []
        self.compute = compute
        self.error: BaseException | None = None
        settings = Options(**{"name": "tester", "until_idle": True, **options})
        super().__init__(
            client,
            identity,
            settings,
            cache=directory / "cache",
            state=directory / "state",
            on_event=self.events.append,
        )
        self._runner = threading.Thread(target=self._run, daemon=True)

    def _execute(self, task: _Task) -> SandboxResult:
        return self.compute(task)

    def _run(self) -> None:
        try:
            self.run()
        except BaseException as exc:
            self.error = exc

    def start(self) -> Volunteer:
        at_work.append(self)
        self._runner.start()
        return self

    def finish(self, seconds: float = 30) -> Volunteer:
        """Wait until :meth:`run` returns, and raise what it raised."""
        self._runner.join(seconds)
        assert not self._runner.is_alive(), f"the harness did not stop within {seconds:.0f} s; events: {self.events}"
        if self.error is not None:
            raise self.error
        return self

    def kinds(self) -> list[str]:
        return [event.kind for event in self.events if event.kind != "waiting"]


@dataclass
class Network:
    """What lies between a harness and its hub. ``faults`` decide, first come first served, what happens to a request."""

    hub: Callable[[httpx.Request], httpx.Response]
    faults: list[Callable[[httpx.Request], httpx.Response | None]] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        for fault in list(self.faults):
            response = fault(request)
            if response is not None:
                return response
        return self.hub(request)

    def client(self, directory: Path, identity: Identity | None = None, **options: Any) -> HubClient:
        http = httpx.Client(transport=httpx.MockTransport(self))
        return HubClient(URL, KnownHubs(directory / "known.json"), identity, http=http, **options)


def endless(chunk: bytes = b"x" * 65536) -> Iterator[bytes]:
    while True:
        yield chunk
