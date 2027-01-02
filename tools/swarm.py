"""Thousands of volunteers against one real hub. Only the computing is replaced by waiting.

    uv run --extra hub python tools/swarm.py --volunteers 2000 --minutes 3                 # with a hub of its own
    uv run --extra hub python tools/swarm.py --volunteers 2000 --url https://hub.example.org    # with one that runs elsewhere

Every simulated volunteer has a key, a network and a history of its own. It registers, asks for tasks, downloads the program,
uploads what "came out", reads the hub's log and checks the proofs, signs and hands in, and says every few seconds that it is
still there, with the same requests in the same order as the harness behind `csci work`. Volunteers come and go, fall asleep
and wake up again, disappear without a word, and some of them lie.

The program that the tasks run is real, and so are the hub's own checks. Its output can be told without running it, which is
what the simulated volunteers do. docs/scale-test.md explains how to read the numbers.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import json
import math
import multiprocessing
import os
import random
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from array import array
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from csci import Graph, Limits, __version__, protocol, quorum
from csci.canonical import digest_bytes, digest_hex, parse_json
from csci.checkpoint import Checkpoint
from csci.client import HubClient, KnownHubs
from csci.evidence import Attestation, LogView, Vote
from csci.identity import Identity
from csci.merkle import verify_consistency
from csci.model import Model, Outcome, Unit, policy_digest
from csci.protocol import (
    HubInfo,
    LeaseGrant,
    LeaseReply,
    LeaseRequest,
    RegisterRequest,
    ReleaseRequest,
    VoteRequest,
)
from csci.runtime import sandbox
from csci.runtime.abi import RUNTIME_ID
from csci.transport import (
    H_HUB_SIGNATURE,
    H_NONCE,
    Question,
    body_hash,
    new_nonce,
    sign_request,
    verify_response,
)

MIB: Final = 2**20
MEMORY_PER_SLOT: Final = 512 * MIB
REUSE_SECONDS: Final = 5.0  # how long the harness's connections can be used again, which is what httpx does
WITNESS_SECONDS: Final = 60.0  # how often the harness looks at the log
ANSWER_SECONDS: Final = 30.0  # the harness's patience with an answer
MAX_BACKOFF: Final = 300.0
NOT_WANTED: Final = (403, 404, 410)
LIES: Final = 0.5  # how often a liar lies
PLATFORMS: Final = ("linux-x86_64",) * 5 + ("windows-x86_64",) * 6 + ("macos-arm64",) * 3 + ("linux-arm64",) * 2

# A program that prints its own arguments. All tasks have arguments of the same length, and so they all take the same number
# of instructions.
PARROT: Final = """
(module
  (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "args_get" (func $arguments (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "_start")
    (drop (call $sizes (i32.const 1024) (i32.const 1028)))
    (drop (call $arguments (i32.const 1088) (i32.const 2048)))
    (i32.store (i32.const 1040) (i32.const 2048))
    (i32.store (i32.const 1044) (i32.load (i32.const 1028)))
    (drop (call $write (i32.const 1) (i32.const 1040) (i32.const 1) (i32.const 1048)))))
"""


# --- the work that nobody does --------------------------------------------------------------------------


def parrot() -> bytes:
    import wasmtime  # noqa: PLC0415 - only the process that submits needs it

    return bytes(wasmtime.wat2wasm(PARROT))


def graph_of(tasks: int, number: int) -> Graph:
    """``tasks`` independent tasks, different from those of every other ``number``."""
    graph = Graph(f"swarm-{number}", title=f"Simulated work, part {number}")
    kernel = graph.kernel("parrot", parrot())
    limits = Limits(fuel=10**8, memory_bytes=2 * MIB, output_bytes=2**16)
    for index in range(tasks):
        graph.task(f"task-{index}", kernel, args=[f"{number:06}-{index:06}"], limits=limits, verify=quorum(2))
    return graph


@dataclass(frozen=True)
class Parrot:
    """What the program prints for given arguments, learned from running it twice."""

    fuel: int
    before: bytes
    after: bytes

    @classmethod
    def learn(cls) -> Parrot:
        wasm, seen = parrot(), []
        limits = Limits(fuel=10**8, memory_bytes=2 * MIB, output_bytes=2**16)
        for argument in ("000000-000000", "123456-654321"):
            unit = Unit(runtime=RUNTIME_ID, kernel=digest_bytes(wasm), args=[argument], limits=limits)
            execution = sandbox.run(unit, wasm, {}, wall_seconds=60).execution
            before, _, after = execution.outputs["stdout"].partition(argument.encode("ascii"))
            seen.append(cls(execution.outcome.fuel, before, after))
            if execution.outcome != seen[-1].outcome(unit)[0]:
                raise SystemExit(f"the program does not do what was expected of it: {execution.outcome}")
        if seen[0] != seen[1]:
            raise SystemExit(
                "the program does not do the same for all arguments, so its results cannot be told in advance"
            )
        return seen[0]

    def outcome(self, unit: Unit, lie: str = "") -> tuple[Outcome, bytes]:
        output = self.before + (lie or unit.args[0]).encode("ascii") + self.after
        outputs = {"stdout": digest_bytes(output), "stderr": digest_bytes(b"")}
        return Outcome(status="ok", reason="exit", exit_code=0, fuel=self.fuel, outputs=outputs), output


# --- talking to the hub ---------------------------------------------------------------------------------


class Trouble(Exception):
    """No proper answer, or one that says: later."""


class Refused(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class Tally:
    """What one process measured."""

    latencies: dict[str, array[float]] = field(default_factory=dict)  # seconds, by kind of request
    answers: Counter[tuple[str, int]] = field(default_factory=Counter)  # by kind and status; 0 is no answer at all
    refusals: Counter[str] = field(default_factory=Counter)
    seconds: dict[int, Counter[str]] = field(default_factory=dict)  # what happened in each second
    slowest: dict[int, float] = field(default_factory=dict)

    def request(self, second: int, kind: str, status: int, took: float) -> None:
        self.latencies.setdefault(kind, array("d")).append(took)
        self.answers[kind, status] += 1
        self.count(second, "requests")
        if status != 200:
            self.count(second, "refused" if status else "unanswered")
        self.slowest[second] = max(self.slowest.get(second, 0.0), took)

    def count(self, second: int, what: str, amount: int = 1) -> None:
        self.seconds.setdefault(second, Counter())[what] += amount

    def add(self, other: Tally) -> None:
        for kind, values in other.latencies.items():
            self.latencies.setdefault(kind, array("d")).extend(values)
        self.answers += other.answers
        self.refusals += other.refusals
        for second, counts in other.seconds.items():
            self.seconds.setdefault(second, Counter()).update(counts)
        for second, slowest in other.slowest.items():
            self.slowest[second] = max(self.slowest.get(second, 0.0), slowest)


@dataclass
class Connection:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    used_at: float = 0.0


class Line:
    """One volunteer's connections to the hub. They are used again as long as the harness would do that, and not longer."""

    def __init__(self, world: World, network: str, chance: random.Random) -> None:
        self._world, self._network = world, network
        self._idle: list[Connection] = []
        # A computer has a limited number of ports for connections from one of its addresses to the same place. On the
        # computer of the hub, there are millions of addresses to take them from.
        self._source = (f"127.{chance.randint(1, 9)}.{chance.randint(1, 250)}.1", 0) if world.is_local else None

    def hang_up(self) -> None:
        for connection in self._idle:
            connection.writer.close()
        self._idle.clear()

    async def _connect(self) -> Connection:
        now = time.monotonic()
        while self._idle:
            connection = self._idle.pop()
            if now - connection.used_at < REUSE_SECONDS and not connection.reader.at_eof():
                return connection
            connection.writer.close()
        world = self._world
        reader, writer = await asyncio.open_connection(
            world.host, world.port, ssl=world.tls, local_addr=self._source, limit=2**20
        )
        return Connection(reader, writer)

    async def exchange(self, method: str, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        """One request. Returns the status, the hub's signature and the body."""
        lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {self._world.authority}",
            f"User-Agent: csci/{__version__}",
            "Accept: */*",
            "Accept-Encoding: identity",
            *(f"{name}: {value}" for name, value in headers.items()),
        ]
        if self._network:
            lines.append(f"X-Forwarded-For: {self._network}")
        if method != "GET":
            lines.append(f"Content-Length: {len(body)}")
        connection = await self._connect()
        try:
            connection.writer.write("\r\n".join([*lines, "", ""]).encode("ascii") + body)
            await connection.writer.drain()
            head = (await connection.reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
            status = int(head[0].split(" ", 2)[1])
            received = {name.lower(): value.strip() for name, _, value in (line.partition(":") for line in head[1:])}
            if received.get("transfer-encoding", "").lower() == "chunked":
                content = await _chunks(connection.reader)
            else:
                content = await connection.reader.readexactly(int(received.get("content-length", "0")))
        except BaseException:
            connection.writer.close()
            raise
        if received.get("connection", "").lower() == "close":
            connection.writer.close()
        else:
            connection.used_at = time.monotonic()
            self._idle.append(connection)
        return status, received.get(H_HUB_SIGNATURE.lower(), ""), content


async def _chunks(reader: asyncio.StreamReader) -> bytes:
    content = b""
    while size := int((await reader.readuntil(b"\r\n")).split(b";")[0], 16):
        content += await reader.readexactly(size)
        await reader.readexactly(2)
    await reader.readuntil(b"\r\n")
    return content


# --- one volunteer --------------------------------------------------------------------------------------


@dataclass(eq=False)
class Task:
    grant: LeaseGrant
    left: float  # seconds of computing that are still to be done
    gone: bool = False


class Volunteer:
    """Does what csci.worker.agent does, except for the computing."""

    def __init__(self, world: World, number: int) -> None:
        self.world, self.number = world, number
        self.chance = random.Random(f"{world.seed} {number}")  # noqa: S311
        self.identity = world.identity(number)
        self.is_liar = self.chance.random() < world.args.liars
        self.slots = self.chance.choice(world.args.cores)
        self.speed = self.chance.lognormvariate(0, 0.4)
        self.line = Line(world, self._network(), self.chance)
        self.tasks: set[Task] = set()
        self.awake = asyncio.Event()
        self.awake.set()
        self.wake = asyncio.Event()
        self.heartbeat_seconds = 20.0
        self.view: Checkpoint | None = None
        self.viewed_at = -math.inf
        self.viewing = asyncio.Lock()
        self.knows: set[str] = set()  # files that were downloaded
        self.leaving = False
        self.jobs: set[asyncio.Task[None]] = set()

    def _network(self) -> str:
        """Most live alone. One in ten shares a network with others, like the pupils of a class."""
        if not self.world.args.networks:
            return ""
        place = self.number if self.chance.random() < 0.9 else -(self.number // 200)
        numbers = random.Random(f"network {place}")  # noqa: S311
        return f"{numbers.randint(11, 99)}.{numbers.randint(1, 250)}.{numbers.randint(1, 250)}.{self.chance.randint(1, 250)}"

    # --- requests --------------------------------------------------------------------------------------

    async def _ask(self, kind: str, method: str, path: str, body: bytes = b"", *, signed: bool = True) -> bytes:
        world = self.world
        nonce = new_nonce()
        if signed:
            now = int(time.time() + world.clock_offset)
            headers = dict(sign_request(self.identity, world.hub, method, path, body_hash(body), now, nonce))
        else:
            headers = {H_NONCE: nonce}
        began = time.monotonic()
        status = 0
        try:
            async with asyncio.timeout(ANSWER_SECONDS):
                status, signature, content = await self.line.exchange(method, path, headers, body)
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            raise Trouble(f"{type(exc).__name__}: {exc}") from exc
        finally:
            world.tally.request(world.second, kind, status, time.monotonic() - began)
        question = Question(method, path, nonce, self.identity.id if signed else "")
        if kind != "download" and not verify_response(world.hub, question, status, content, signature):
            world.tally.refusals[f"HTTP {status} without the hub's signature"] += 1
            raise Trouble(f"HTTP {status} without the hub's signature")
        if status == 200:
            return content
        message = re.sub(r"[0-9a-f]{8,}|\d+", "N", str(parse_json(content).get("error")) if kind != "download" else "")
        world.tally.refusals[f"HTTP {status}: {message}"] += 1
        if status in (401, 408, 429) or status >= 500:
            raise Trouble(message)
        raise Refused(status, message)

    async def _post(self, kind: str, path: str, message: Model | None = None) -> bytes:
        return await self._ask(kind, "POST", path, message.to_canonical() if message is not None else b"{}")

    async def _patiently(self, attempt: Callable[[], Awaitable[bool]], task: Task | None = None) -> bool:
        """Try again and again, as the harness does, until it worked or nobody wants it any more."""
        delay = 1.0
        while not self.leaving and not (task and task.gone):
            try:
                return await attempt()
            except Trouble:
                await asyncio.sleep(delay * self.chance.uniform(0.5, 1.5))
                delay = min(delay * 2, MAX_BACKOFF)
            except Refused:
                return False
        return False

    # --- a session -------------------------------------------------------------------------------------

    async def session(self) -> None:
        """From the arrival to the end, which is not always a proper goodbye."""
        args, world = self.world.args, self.world
        world.tally.count(world.second, "arrived")
        self.leaving = False
        ends_at = time.monotonic() + self.chance.expovariate(1 / args.stay_seconds)
        vanishes = self.chance.random() < args.vanishing
        background = [asyncio.create_task(self._heartbeats()), asyncio.create_task(self._naps())]
        try:
            if await self._patiently(self._arrive):
                await self._work(ends_at, vanishes)
            if not vanishes:
                self.leaving = True
                for task in list(self.tasks):
                    with contextlib.suppress(Trouble, Refused):
                        request = ReleaseRequest(reason="shutdown")
                        await self._post("release", f"/v1/leases/{task.grant.lease}/release", request)
        finally:
            self.leaving = True
            for job in (*background, *self.jobs):
                job.cancel()
            await asyncio.gather(*background, *self.jobs, return_exceptions=True)
            self.tasks.clear()
            self.line.hang_up()
            world.tally.count(world.second, "vanished" if vanishes else "left")

    async def _arrive(self) -> bool:
        info = HubInfo.from_json(await self._ask("hello", "GET", "/v1/hub", signed=False))
        self.heartbeat_seconds = float(info.heartbeat_seconds)
        platform = PLATFORMS[self.number % len(PLATFORMS)]
        await self._post("register", "/v1/workers", RegisterRequest(name=f"simulated-{self.number}", platform=platform))
        await self._look_at_the_log()
        return True

    async def _work(self, ends_at: float, vanishes: bool) -> None:
        backoff = 1.0
        while (left := ends_at - time.monotonic()) > 0 and not self.leaving:
            await self.awake.wait()
            free = self.slots - len(self.tasks)
            if free <= 0:
                await self._rest(left)
                continue
            try:
                reply = await self._lease(free)
            except Trouble:
                await self._rest(min(left, backoff * self.chance.uniform(0.5, 1.5)))
                backoff = min(backoff * 2, MAX_BACKOFF)
                continue
            except Refused:
                return  # suspended
            backoff = 1.0
            for grant in reply.leases:
                self._start(grant)
            if not reply.leases:
                self.world.tally.count(self.world.second, "found nothing")
                await self._rest(min(left, max(1, reply.retry_after) * self.chance.uniform(0.8, 1.4)))

    async def _rest(self, seconds: float) -> None:
        """Wait, but not longer than until a task has ended."""
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(seconds):
                await self.wake.wait()
        self.wake.clear()

    async def _lease(self, free: int) -> LeaseReply:
        """As many tasks as fit side by side, or failing that one that may use all the memory."""
        memory = (self.slots - len(self.tasks)) * MEMORY_PER_SLOT
        reply = LeaseReply(leases=[], retry_after=5, waiting={}, drained=False)
        for slots in dict.fromkeys((free, 1)):
            request = LeaseRequest(slots=slots, memory_bytes=memory // slots, runtime=RUNTIME_ID)
            content = await self._post("lease", "/v1/leases", request)
            reply = LeaseReply.from_json(content)
            if reply.leases:
                break
        self.heartbeat_seconds = float(getattr(reply, "heartbeat_seconds", self.heartbeat_seconds))
        return reply

    def _start(self, grant: LeaseGrant) -> None:
        typical = self.world.args.task_seconds
        seconds = typical * self.speed * self.chance.uniform(0.8, 1.25)
        task = Task(grant, seconds)
        self.tasks.add(task)
        job = asyncio.create_task(self._do(task))
        self.jobs.add(job)

        def done(ended: asyncio.Task[None]) -> None:
            self.jobs.discard(ended)
            self.tasks.discard(task)
            self.wake.set()
            if not ended.cancelled() and (problem := ended.exception()) is not None:
                self.world.tally.refusals[f"a mistake in this program: {problem!r}"] += 1

        job.add_done_callback(done)

    async def _do(self, task: Task) -> None:
        world, grant = self.world, task.grant
        if grant.unit.kernel not in self.knows:
            await self._patiently(lambda: self._download(grant.unit.kernel), task)
        while task.left > 0 and not task.gone:  # the computing. Who sleeps does not get on with it
            await self.awake.wait()
            step = min(task.left, 5.0)
            await asyncio.sleep(step)
            task.left -= step
        lie = (
            f"{self.chance.randrange(10**6):06}-{self.number:06}"
            if self.is_liar and self.chance.random() < LIES
            else ""
        )
        outcome, output = world.parrot.outcome(grant.unit, lie)

        uploaded = False

        async def hand_in() -> bool:
            nonlocal uploaded
            lease = f"/v1/leases/{grant.lease}"
            if not uploaded:
                await self._ask("upload", "PUT", f"{lease}/outputs/{digest_bytes(output)}", output)
                uploaded = True
            if time.monotonic() - self.viewed_at > WITNESS_SECONDS:
                await self._look_at_the_log()
            await self._post("result", f"{lease}/result", self._ballot(grant, outcome))
            return True

        if await self._patiently(hand_in, task):
            world.tally.count(world.second, "lies" if lie else "results")
        else:
            world.tally.count(world.second, "in vain")

    def _ballot(self, grant: LeaseGrant, outcome: Outcome) -> VoteRequest:
        assert self.view is not None
        attestation = Attestation(
            hub=self.world.hub,
            worker=self.identity.id,
            unit=grant.unit.key,
            policy=policy_digest(grant.policy),
            outcome=outcome.digest,
            log=LogView(size=self.view.size, root="sha256:" + self.view.root.hex()),
        )
        return VoteRequest(vote=Vote.sign(attestation, self.identity), outcome=outcome)

    async def _download(self, digest: str) -> bool:
        content = await self._ask("download", "GET", f"/v1/blobs/{digest}", signed=False)
        if digest_bytes(content) != digest:
            raise Trouble("a damaged file")
        self.knows.add(digest)
        return True

    async def _look_at_the_log(self) -> None:
        """Accept a new checkpoint only with the proof that it extends the last one, as every harness does."""
        async with self.viewing:
            if time.monotonic() - self.viewed_at <= WITNESS_SECONDS:
                return
            note = await self._ask("checkpoint", "GET", "/v1/log/checkpoint", signed=False)
            new, old = Checkpoint.verify(note, self.world.hub), self.view
            if old is not None and 0 < old.size < new.size:
                path = f"/v1/log/consistency/{old.size}/{new.size}"
                answer = parse_json(await self._ask("consistency", "GET", path, signed=False))
                proof = [base64.b64decode(item, validate=True) for item in answer["proof"]]
                if not verify_consistency(old.size, new.size, old.root, new.root, proof):
                    self.world.tally.refusals["THE HUB CONTRADICTS ITS OWN LOG"] += 1
            if old is None or new.size >= old.size:
                self.view = new
            self.viewed_at = time.monotonic()

    # --- still there -----------------------------------------------------------------------------------

    async def _heartbeats(self) -> None:
        """Say that the running tasks are still being computed. All that depends on the protocol's heartbeat is here."""
        while True:
            await asyncio.sleep(self.heartbeat_seconds * self.chance.uniform(0.95, 1.0))
            await self.awake.wait()
            if not self.tasks:
                continue
            with contextlib.suppress(Trouble, Refused):
                if hasattr(protocol, "HeartbeatRequest"):
                    await self._beat_once()
                else:
                    await self._beat_for_each()

    async def _beat_once(self) -> None:
        tasks = {task.grant.lease: task for task in self.tasks}
        request = protocol.HeartbeatRequest(leases=sorted(tasks))  # type: ignore[attr-defined]
        reply = parse_json(await self._post("heartbeat", "/v1/heartbeat", request))
        self.heartbeat_seconds = float(reply["heartbeat_seconds"])
        for lease in reply["gone"]:
            self._is_gone(tasks[lease])

    async def _beat_for_each(self) -> None:
        for task in list(self.tasks):
            try:
                await self._post("heartbeat", f"/v1/leases/{task.grant.lease}/heartbeat")
            except Refused as exc:
                if exc.status in NOT_WANTED:
                    self._is_gone(task)

    def _is_gone(self, task: Task) -> None:
        task.gone = True
        self.world.tally.count(self.world.second, "no longer wanted")

    async def _naps(self) -> None:
        """A laptop that is closed and opened again. Nothing happens on it in between, and the hub hears nothing."""
        args = self.world.args
        while args.naps_per_hour:
            await asyncio.sleep(self.chance.expovariate(args.naps_per_hour / 3600))
            self.awake.clear()
            self.world.tally.count(self.world.second, "fell asleep")
            await asyncio.sleep(self.chance.uniform(0.5, 1.5) * args.nap_seconds)
            self.awake.set()


# --- many volunteers ------------------------------------------------------------------------------------


class World:
    """Everything that the volunteers of one process share."""

    def __init__(
        self, args: argparse.Namespace, url: str, hub: str, offset: float, learned: Parrot, began: float
    ) -> None:
        self.args, self.hub, self.clock_offset, self.parrot = args, hub, offset, learned
        parts = urlsplit(url)
        self.authority, self.host = parts.netloc, parts.hostname or ""
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.tls = ssl.create_default_context() if parts.scheme == "https" else None
        self.is_local = self.host == "127.0.0.1" and sys.platform == "linux"
        self.seed = args.seed
        self.began = began
        self.tally = Tally()
        self.present = 0

    @property
    def second(self) -> int:
        return int(time.time() - self.began)

    def identity(self, number: int) -> Identity:
        return identity_of(self.seed, number)

    async def live(self, numbers: Sequence[int]) -> None:
        """All of these volunteers, until the time is over."""
        ends_at = self.began + self.args.minutes * 60
        lives = [asyncio.create_task(self._life(number, ends_at)) for number in numbers]
        while (left := ends_at - time.time()) > 0:
            await asyncio.sleep(min(1.0, left))
            self.tally.count(self.second, "present", self.present)
            busy = sum(len(volunteer.tasks) for volunteer in self.volunteers.values())
            self.tally.count(self.second, "running", busy)
        for life in lives:
            life.cancel()
        await asyncio.gather(*lives, return_exceptions=True)

    volunteers: dict[int, Volunteer]

    async def _life(self, number: int, ends_at: float) -> None:
        """Come, go, and come back some time later."""
        volunteer = self.volunteers[number]
        await asyncio.sleep(max(0.0, self.began - time.time()) + volunteer.chance.random() * self.args.ramp_seconds)
        while time.time() < ends_at:
            self.present += 1
            try:
                await volunteer.session()
            except (Trouble, Refused, ValueError) as exc:
                self.tally.refusals[f"a session ended: {exc!r}"] += 1
            finally:
                self.present -= 1
            await asyncio.sleep(volunteer.chance.uniform(0.2, 1.8) * self.args.away_seconds)


def identity_of(seed: int, number: int) -> Identity:
    return Identity.from_seed(bytes.fromhex(digest_hex(digest_bytes(f"swarm {seed} {number}".encode()))))


def crowd(numbers: range, arguments: tuple[Any, ...], results: Any) -> None:
    """One process full of volunteers."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # the first process decides when it is over
    allow_many_files()
    world = World(*arguments)

    async def everybody() -> None:
        world.volunteers = {number: Volunteer(world, number) for number in numbers}
        await world.live(numbers)

    asyncio.run(everybody())
    results.put(world.tally)


def allow_many_files() -> None:
    """Every connection is an open file."""
    with contextlib.suppress(ImportError, ValueError, OSError):
        import resource  # noqa: PLC0415 - POSIX only

        _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))


# --- the hub --------------------------------------------------------------------------------------------


class OwnHub:
    """A hub on this computer, started as an operator would, with everything in a temporary directory."""

    def __init__(self, args: argparse.Namespace, scratch: Path) -> None:
        self.root = scratch / "hub"
        os.environ["CSCI_HOME"] = str(scratch / "operator")
        csci = (sys.executable, "-m", "csci", "hub")
        trusted = ("--trusted-proxy", "127.0.0.0/8")
        subprocess.run([*csci, "init", str(self.root), "--name", "Swarm", *trusted], check=True, capture_output=True)
        if args.established:
            self._give_a_record(args)
        with socket.socket() as found:
            found.bind(("127.0.0.1", 0))
            port = found.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        self.log = (scratch / "hub.log").open("wb")
        command = [*csci, "serve", str(self.root), "--port", str(port), *args.serve]
        self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log)

    def _give_a_record(self, args: argparse.Namespace) -> None:
        """As if some volunteers had been there for long. Newcomers are checked more and may hold less."""
        from csci.hub.core import Hub  # noqa: PLC0415 - not needed for a hub elsewhere

        old = random.Random(f"{args.seed} established")  # noqa: S311
        numbers = [number for number in range(args.volunteers) if old.random() < args.established]
        with contextlib.closing(Hub(self.root)) as hub, hub.db.write() as tx:
            now = hub.now()
            tx.executemany(
                "INSERT INTO workers (id, name, platform, status, network, accepted, streak, created_at, seen_at) "
                "VALUES (?, ?, 'other', 'active', '', 400, 400, ?, ?)",
                [(identity_of(args.seed, n).id, f"simulated-{n}", now - 1e6, now - 1e5) for n in numbers],
            )

    def resources(self) -> dict[str, float]:
        """Processor time and memory of the server's processes, and of the sandboxes in which it checks results."""
        server, sandboxes = Usage(), Usage()
        for pid in [self.process.pid, *_descendants(self.process.pid)]:
            (sandboxes if b"csci.runtime.child" in _read(pid, "cmdline") else server).add(pid)
        database = sum(file.stat().st_size for file in self.root.glob("hub.db*"))
        return {
            "server_processor_seconds": server.seconds,
            "server_memory_bytes": server.memory,
            "checks_processor_seconds": sandboxes.seconds + server.seconds_of_children,
            "database_bytes": database,
            "files_bytes": sum(file.stat().st_size for file in (self.root / "blobs").rglob("*") if file.is_file()),
        }

    def stop(self) -> int | None:
        self.process.send_signal(signal.SIGTERM)
        try:
            return self.process.wait(60)
        except subprocess.TimeoutExpired:
            self.process.kill()
            return None
        finally:
            self.log.close()


@dataclass
class Usage:
    seconds: float = 0.0
    seconds_of_children: float = 0.0
    memory: int = 0

    def add(self, pid: int) -> None:
        numbers = _read(pid, "stat").rpartition(b")")[2].split()
        if len(numbers) > 21:
            tick = os.sysconf("SC_CLK_TCK")
            self.seconds += (int(numbers[11]) + int(numbers[12])) / tick
            self.seconds_of_children += (int(numbers[13]) + int(numbers[14])) / tick
            self.memory += int(numbers[21]) * os.sysconf("SC_PAGE_SIZE")


def _read(pid: int, name: str) -> bytes:
    try:
        return Path(f"/proc/{pid}/{name}").read_bytes()
    except OSError:
        return b""


def _descendants(pid: int) -> list[int]:
    found = []
    for file in Path(f"/proc/{pid}/task").glob("*/children"):
        with contextlib.suppress(OSError):
            for child in map(int, file.read_text(encoding="ascii").split()):
                found += [child, *_descendants(child)]
    return found


class Supply:
    """Keeps enough simulated work on offer."""

    def __init__(self, client: HubClient, args: argparse.Namespace) -> None:
        self._client, self._args = client, args
        self._parts = 0
        # Another number for every run of this program, or a hub that was used before would know all results already.
        self._first = int(time.time()) % 900_000

    def add(self) -> float:
        from csci.cli.computations import submit_graph  # noqa: PLC0415

        graph = graph_of(self._args.tasks, self._first + self._parts)
        began = time.monotonic()
        submit_graph(self._client, graph)
        self._parts += 1
        return time.monotonic() - began

    def is_short(self, stats: Mapping[str, Any]) -> bool:
        needed = self._args.volunteers * sum(self._args.cores) / len(self._args.cores)
        return bool(stats["tasks"]["open"] < needed)


# --- the numbers ----------------------------------------------------------------------------------------


def percentiles(values: Sequence[float]) -> dict[str, float]:
    """In milliseconds. Exact, from all requests."""
    ordered = sorted(values)
    picks = {"p50": 0.5, "p90": 0.9, "p99": 0.99, "p999": 0.999}
    found = {name: ordered[min(int(len(ordered) * share), len(ordered) - 1)] for name, share in picks.items()}
    return {name: round(1000 * value, 1) for name, value in {**found, "most": ordered[-1]}.items()}


def evaluated(args: argparse.Namespace, tally: Tally, watched: list[dict[str, Any]], took: float) -> dict[str, Any]:
    """Everything after the ramp, which is not what a hub is like most of the time."""
    settled = range(int(args.ramp_seconds), int(args.minutes * 60))
    happened: Counter[str] = Counter()
    for second in settled:
        happened += tally.seconds.get(second, Counter())
    span = max(len(settled), 1)
    everything = array("d")
    for values in tally.latencies.values():
        everything.extend(values)
    requests = sum(tally.answers.values())
    fine = sum(count for (_, status), count in tally.answers.items() if status == 200)
    return {
        "volunteers": args.volunteers,
        "minutes": args.minutes,
        "ramp_seconds": args.ramp_seconds,
        "task_seconds": args.task_seconds,
        "cores": args.cores,
        "processes": args.processes,
        "liars": args.liars,
        "established": args.established,
        "present_on_average": round(happened["present"] / span),
        "tasks_running_on_average": round(happened["running"] / span),
        "results_per_second": round((happened["results"] + happened["lies"]) / span, 1),
        "requests_per_second": round(happened["requests"] / span, 1),
        "requests": requests,
        "answered_properly": fine,
        "not_answered": sum(count for (_, status), count in tally.answers.items() if status == 0),
        "latency_ms": percentiles(everything) if everything else {},
        "latency_ms_by_request": {kind: percentiles(values) for kind, values in sorted(tally.latencies.items())},
        "answers": {
            f"{kind} {status or 'no answer'}": count for (kind, status), count in sorted(tally.answers.items())
        },
        "refusals": dict(tally.refusals.most_common(30)),
        "totals": dict(sum(tally.seconds.values(), Counter())),
        "took_seconds": round(took, 1),
        "hub": watched[-1] if watched else {},
        "timeline": {
            "seconds": list(range(int(args.minutes * 60))),
            **{
                name: [tally.seconds.get(second, Counter())[name] for second in range(int(args.minutes * 60))]
                for name in ("present", "running", "results", "lies", "requests", "refused", "unanswered")
            },
            "slowest_ms": [round(1000 * tally.slowest.get(second, 0.0), 1) for second in range(int(args.minutes * 60))],
            "hub": watched,
        },
    }


def in_words(result: Mapping[str, Any]) -> str:
    latency = result["latency_ms"]
    lines = [
        f"{result['present_on_average']:,} volunteers present on average, {result['tasks_running_on_average']:,} tasks running",
        f"{result['results_per_second']:,} results and {result['requests_per_second']:,} requests per second",
        f"answers after {latency.get('p50')} ms (half of them), {latency.get('p99')} ms (99 %), at most {latency.get('most')} ms",
        f"{result['requests']:,} requests, {result['requests'] - result['answered_properly']:,} of them refused or not answered",
    ]
    hub = result["hub"]
    if "server_processor_seconds" in hub:
        lines.append(
            f"the hub's server used {hub['server_cores']:.2f} cores and {hub['server_memory_bytes'] / MIB:,.0f} MiB of memory, "
            f"its database has {hub['database_bytes'] / MIB:,.0f} MiB"
        )
    lines += [f"  {count:>9,}  {what}" for what, count in result["refusals"].items()]
    return "\n".join(lines)


# --- the whole ------------------------------------------------------------------------------------------


def run(args: argparse.Namespace) -> dict[str, Any]:
    allow_many_files()
    scratch = Path(tempfile.mkdtemp(prefix="csci-swarm-", dir=args.scratch))
    hub = None
    try:
        hub = OwnHub(args, scratch) if args.url is None else None
        url = args.url or hub.url  # type: ignore[union-attr]
        home = scratch / "operator"
        identity = Identity.load_or_create(home / "identity.pem") if hub else Identity.load(args.key)
        client = HubClient(url, KnownHubs(scratch / "known_hubs.json"), identity)
        info = _hello(client)
        supply = Supply(client, args)
        print(f"Handing in {args.tasks:,} tasks", flush=True)
        print(f"  took {supply.add():.1f} s", flush=True)
        return _perform(args, client, info, supply, hub)
    finally:
        if hub is not None:
            status = hub.stop()
            print(f"The hub ended with status {status}", flush=True)
            sys.stdout.write((scratch / "hub.log").read_text(encoding="utf-8", errors="replace")[-3000:])
        shutil.rmtree(scratch, ignore_errors=True)


def _hello(client: HubClient) -> HubInfo:
    deadline = time.monotonic() + 30
    while True:
        try:
            return client.info()
        except Exception:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def _perform(
    args: argparse.Namespace, client: HubClient, info: HubInfo, supply: Supply, hub: OwnHub | None
) -> dict[str, Any]:
    context = multiprocessing.get_context("spawn")
    results = context.Queue()
    began = time.time() + 3 + args.volunteers / 5000  # the processes need a moment to make all the keys
    shared = (args, client.url, client.hub, info.time - time.time(), Parrot.learn(), began)
    processes = [
        context.Process(target=crowd, args=(range(start, args.volunteers, args.processes), shared, results))
        for start in range(args.processes)
    ]
    for process in processes:
        process.start()
    watched: list[dict[str, Any]] = []
    first = hub.resources() if hub else {}
    ends_at = began + args.minutes * 60
    look_at = began
    while time.time() < ends_at and all(process.is_alive() for process in processes):
        time.sleep(max(0.0, min(look_at, ends_at) - time.time()))
        look_at += 5
        sample: dict[str, Any] = {"second": round(time.time() - began, 1)}
        try:
            stats = client.get_json("/v1/stats")
            sample |= {"accepted": stats["results"], "open": stats["tasks"]["open"], "review": stats["tasks"]["review"]}
            sample |= {"audits_waiting": stats["audits_waiting"], "log_size": stats["log_size"]}
            sample["active"] = stats["volunteers"]["active"]
            if supply.is_short(stats) and time.time() < ends_at - 10:
                print(f"{sample['second']:6.0f} s  more work, handed in within {supply.add():.1f} s", flush=True)
        except Exception as exc:
            sample["trouble"] = f"{type(exc).__name__}: {exc}"
        if hub is not None:
            sample |= hub.resources()
            spent = sample["server_processor_seconds"] - (watched[-1] if watched else first)["server_processor_seconds"]
            since = sample["second"] - (watched[-1]["second"] if watched else 0)
            sample["server_cores"] = round(spent / max(since, 0.1), 2)
        watched.append(sample)
        print(
            "  ".join(f"{name} {value}" for name, value in sample.items() if name not in ("files_bytes", "trouble"))
            + sample.get("trouble", ""),
            flush=True,
        )
    total = Tally()
    for _ in processes:
        total.add(results.get(timeout=120))
    for process in processes:
        process.join()
    if watched and hub is not None:
        whole = watched[-1]["server_processor_seconds"] - first["server_processor_seconds"]
        watched.append({**watched[-1], "server_cores": round(whole / max(watched[-1]["second"], 1), 2)})
    return evaluated(args, total, watched, time.time() - began)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add = parser.add_argument
    add("--url", help="a hub that runs elsewhere (default: start one here)")
    add("--key", type=Path, help="the key that may submit there, such as ~/.config/csci/identity.pem")
    add("--no-networks", dest="networks", action="store_false", help="do not claim to speak for many networks")
    add("--serve", nargs=argparse.REMAINDER, default=[], help="everything after this goes to csci hub serve")
    add("--volunteers", type=int, default=1000)
    add("--processes", type=int, default=2, help="processes that play them (default: 2)")
    add("--minutes", type=float, default=3.0)
    add("--ramp-seconds", type=float, default=30.0, help="all of them arrive within this time (default: 30)")
    add(
        "--task-seconds",
        type=float,
        default=120.0,
        help="how long a typical volunteer computes one task (default: 120)",
    )
    add(
        "--cores", type=int, nargs="+", default=[1, 2, 4, 8], help="tasks at a time; every volunteer draws one of these"
    )
    add("--tasks", type=int, default=20_000, help="tasks handed in at a time (default: 20000)")
    add("--stay-seconds", type=float, default=1800.0, help="how long a volunteer stays on average (default: 1800)")
    add("--away-seconds", type=float, default=60.0, help="and how long until they are back (default: 60)")
    add("--vanishing", type=float, default=0.3, help="share of the sessions that end without a word (default: 0.3)")
    add("--naps-per-hour", type=float, default=0.5, help="how often a computer falls asleep (default: 0.5)")
    add("--nap-seconds", type=float, default=150.0, help="and for how long (default: 150)")
    add("--liars", type=float, default=0.01, help="share of volunteers who lie in every second result (default: 0.01)")
    add("--established", type=float, default=0.0, help="share of volunteers with a record, only with a hub of our own")
    add("--seed", type=int, default=1)
    add("--scratch", type=Path, help="where to keep the hub (default: the system's directory for temporary files)")
    add("-o", "--output", type=Path, metavar="FILE", help="write all numbers to this JSON file")
    args = parser.parse_args()
    if args.url and (not args.key or args.established):
        parser.error("a hub elsewhere needs --key, and does not take anybody's word for --established")
    result = run(args)
    print(in_words(result))
    if args.output:
        args.output.write_text(json.dumps(result, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
