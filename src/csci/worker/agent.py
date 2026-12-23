"""The volunteer harness: fetch work, run it in the sandbox, sign what came out.

The harness itself never executes anything it received. It holds the signing key and the network connection, and hands
each task to a disposable sandbox process that has neither.
"""

from __future__ import annotations

import contextlib
import random
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

from csci.blobs import BlobError, BlobStore
from csci.client import HubClient, HubRefused, HubUnreachable, printable
from csci.evidence import Attestation, Vote
from csci.identity import Identity
from csci.local import execute_unit
from csci.model import CertificatePolicy, Outcome, Unit, policy_digest
from csci.protocol import (
    LeaseGrant,
    LeaseReply,
    LeaseRequest,
    RegisterRequest,
    ReleaseReason,
    ReleaseRequest,
    VoteRequest,
)
from csci.runtime.abi import RUNTIME_ID
from csci.runtime.errors import HostError
from csci.runtime.sandbox import CompileCache, SandboxResult
from csci.worker.platform import platform_name
from csci.worker.witness import Witness

MIB: Final = 2**20
PROCESS_OVERHEAD: Final = 256 * MIB  # interpreter, engine and compiler, on top of what the guest may use
MAX_KERNEL_BYTES: Final = 64 * MIB
WITNESS_SECONDS: Final = 60.0
DELIVERY_SECONDS: Final = 6 * 3600.0  # how long to keep trying to hand in a finished result
MAX_BACKOFF: Final = 300.0

EventKind = Literal["started", "counted", "late", "dropped", "failed", "waiting", "offline", "online"]


@dataclass(frozen=True)
class Event:
    """Something worth telling the volunteer."""

    kind: EventKind
    task: str = ""
    detail: str = ""
    seconds: float = 0.0


@dataclass(frozen=True)
class Options:
    name: str
    slots: int = 1
    memory_bytes: int = 2048 * MIB  # for all slots together
    disk_bytes: int = 2048 * MIB  # for cached downloads
    max_input_bytes: int = 1024 * MIB  # for one task
    task_seconds: float = 6 * 3600.0
    max_tasks: int | None = None
    until_idle: bool = False


@dataclass
class _Task:
    grant: LeaseGrant
    cancel: threading.Event = field(default_factory=threading.Event)
    unwanted: str = ""

    @property
    def label(self) -> str:
        return self.grant.unit.key.removeprefix("sha256:")[:12]


def footprint(unit: Unit) -> int:
    """Memory to set aside for one task, everything included."""
    return unit.limits.memory_bytes + 2 * unit.limits.output_bytes + PROCESS_OVERHEAD


class Agent:
    """Works for one hub until told to stop."""

    def __init__(
        self,
        client: HubClient,
        identity: Identity,
        options: Options,
        *,
        cache: Path,
        state: Path,
        on_event: Callable[[Event], None] = lambda _: None,
    ) -> None:
        self._client = client
        self._identity = identity
        self._options = options
        self._store = BlobStore(cache / "blobs")
        self._compiled = CompileCache(cache / "compiled")
        self._state = state
        self._on_event = on_event
        self._tasks: dict[str, _Task] = {}
        self._lock = threading.Lock()
        self._draining = threading.Event()
        self._stopping = threading.Event()
        self._wake = threading.Event()
        self._heartbeat_seconds = 20.0
        self._witness: Witness | None = None
        self._witnessed_at = 0.0
        self._fatal: BaseException | None = None
        self.finished = 0

    # --- control ---------------------------------------------------------------------------------------

    def drain(self) -> None:
        """Take nothing new, finish what is running, then return from :meth:`run`."""
        self._draining.set()
        self._wake.set()

    def abandon(self) -> None:
        """Stop now and give everything back."""
        self._stopping.set()
        self._draining.set()
        with self._lock:
            for task in self._tasks.values():
                task.cancel.set()
        self._wake.set()

    def run(self) -> None:
        """Volunteer until drained, abandoned, idle (with ``until_idle``) or out of ``max_tasks``."""
        info = self._client.info()
        if info.runtime != RUNTIME_ID:
            raise HubRefused(
                409, f"this hub needs csci {info.version} (runtime {info.runtime}); you have runtime {RUNTIME_ID}"
            )
        self._heartbeat_seconds = float(max(1, info.heartbeat_seconds))
        self._client.post("/v1/workers", RegisterRequest(name=self._options.name, platform=platform_name()))
        self._witness = Witness(self._client, self._state)
        self._refresh_view(force=True)
        heart = threading.Thread(target=self._heartbeats, name="csci-heartbeat", daemon=True)
        heart.start()
        with ThreadPoolExecutor(self._options.slots, thread_name_prefix="csci-task") as pool:
            try:
                self._loop(pool)
            except BaseException:
                self.abandon()
                raise
        self._stopping.set()
        heart.join()
        if self._fatal is not None:
            raise self._fatal

    # --- main loop -------------------------------------------------------------------------------------

    def _loop(self, pool: ThreadPoolExecutor) -> None:
        backoff, granted, offline = 1.0, 0, False
        while True:
            with self._lock:
                running = len(self._tasks)
                reserved = sum(footprint(task.grant.unit) for task in self._tasks.values())
            free = self._options.slots - running
            if self._options.max_tasks is not None:
                free = min(free, self._options.max_tasks - granted)
            if self._draining.is_set() or (free <= 0 and running == 0):
                if running == 0:
                    return
                self._pause(3600)
                continue
            if free <= 0:
                self._pause(3600)
                continue
            try:
                reply = self._ask(free, self._options.memory_bytes - reserved)
                if offline:
                    offline = False
                    self._on_event(Event("online"))
                backoff = 1.0
            except HubUnreachable as exc:
                if not offline:
                    offline = True
                    self._on_event(Event("offline", detail=str(exc)))
                self._pause(backoff * random.uniform(0.5, 1.5))  # noqa: S311
                backoff = min(backoff * 2, MAX_BACKOFF)
                continue
            for grant in reply.leases:
                granted += 1
                self._start(pool, grant)
            if not reply.leases:
                if self._options.until_idle and running == 0 and not reply.waiting:
                    return
                self._on_event(Event("waiting", detail="; ".join(f"{n} {why}" for why, n in reply.waiting.items())))
                self._pause(max(1, reply.retry_after) * random.uniform(0.8, 1.4))  # noqa: S311

    def _pause(self, seconds: float) -> None:
        """Wait, but not longer than until something happens."""
        self._wake.wait(seconds)
        self._wake.clear()

    def _ask(self, slots: int, memory: int) -> LeaseReply:
        """Ask for as many tasks as fit side by side, or failing that for one that may use everything left."""
        share = memory // slots - PROCESS_OVERHEAD
        reply = self._lease(slots, share)
        if not reply.leases and slots > 1:
            return self._lease(1, memory - PROCESS_OVERHEAD)
        return reply

    def _lease(self, slots: int, memory: int) -> LeaseReply:
        request = LeaseRequest(slots=slots, memory_bytes=max(memory, 0), runtime=RUNTIME_ID)
        return LeaseReply.from_wire(self._client.post("/v1/leases", request))

    def _start(self, pool: ThreadPoolExecutor, grant: LeaseGrant) -> None:
        task = _Task(grant)
        with self._lock:
            self._tasks[grant.lease] = task
        self._on_event(Event("started", task.label))

        def done(future: Future[None]) -> None:
            with self._lock:
                self._tasks.pop(grant.lease, None)
            error = future.exception()
            if error is not None:
                self._fatal = self._fatal or error
                self.abandon()
            self._wake.set()

        pool.submit(self._work, task).add_done_callback(done)

    # --- one task --------------------------------------------------------------------------------------

    def _work(self, task: _Task) -> None:
        started = time.monotonic()
        try:
            self._accept_locally(task.grant.unit)
            self._fetch(task)
            result = self._execute(task)
        except _Declined as exc:
            self._give_back(task, "declined", str(exc))
            return
        except HostError as exc:
            if exc.code == "cancelled" and task.unwanted:
                self._on_event(Event("dropped", task.label, task.unwanted))
            else:
                self._give_back(task, "shutdown" if self._stopping.is_set() else exc.code, exc.message)
            return
        except (HubUnreachable, BlobError) as exc:
            self._give_back(task, "declined", f"could not fetch inputs: {exc}")
            return
        self._deliver(task, result, time.monotonic() - started)

    def _accept_locally(self, unit: Unit) -> None:
        """The hub does not get to decide what this machine puts up with."""
        if unit.runtime != RUNTIME_ID:
            raise _Declined(f"needs runtime {unit.runtime}")
        if footprint(unit) > self._options.memory_bytes:
            raise _Declined("needs more memory than allowed here")

    def _fetch(self, task: _Task) -> None:
        unit = task.grant.unit
        allowance = self._options.max_input_bytes
        for digest in sorted({unit.kernel, *unit.files.values()}):
            limit = min(allowance, MAX_KERNEL_BYTES) if digest == unit.kernel else allowance
            if digest not in self._store:
                self._download(task, digest, limit)
            size = self._store.size(digest)
            allowance -= size
            if allowance < 0:
                raise _Declined("its inputs are larger than allowed here")
            if task.cancel.is_set():
                raise HostError("cancelled", "stopped while downloading")

    def _download(self, task: _Task, digest: str, limit: int, attempts: int = 5) -> None:
        for attempt in range(attempts):
            try:
                self._client.download(digest, self._store, limit)
                return
            except HubUnreachable:
                if attempt == attempts - 1:
                    raise
                if task.cancel.wait(2.0**attempt * random.uniform(0.5, 1.5)):  # noqa: S311
                    raise HostError("cancelled", "stopped while downloading") from None

    def _execute(self, task: _Task) -> SandboxResult:
        return execute_unit(
            task.grant.unit,
            self._store,
            wall_seconds=self._options.task_seconds,
            cancel=task.cancel,
            cache=self._compiled,
        )

    def outcome_to_report(self, grant: LeaseGrant, result: SandboxResult) -> Outcome:
        outcome = result.execution.outcome
        if isinstance(grant.policy, CertificatePolicy):
            return outcome.certified(grant.policy.outputs)
        return outcome

    def _deliver(self, task: _Task, result: SandboxResult, seconds: float) -> None:
        """Upload and vote, patiently: the work is done, and the network may take its time."""
        grant, outcome = task.grant, self.outcome_to_report(task.grant, result)
        contents = {digest: name for name, digest in outcome.outputs.items() if result.execution.outputs[name]}
        deadline, delay = time.monotonic() + DELIVERY_SECONDS, 1.0
        uploaded: set[str] = set()
        while True:
            try:
                for digest, name in contents.items():
                    if digest not in uploaded:
                        self._client.upload(f"/v1/leases/{grant.lease}/outputs", result.execution.outputs[name])
                        uploaded.add(digest)
                self._refresh_view()
                reply = self._client.post(f"/v1/leases/{grant.lease}/result", self._ballot(grant, outcome))
                self.finished += 1
                self._on_event(Event("counted" if reply["state"] == "counted" else "late", task.label, "", seconds))
                self._store.trim(self._options.disk_bytes, keep=self._in_use())
                return
            except HubRefused as exc:
                if exc.status == 410 and contents and not uploaded:
                    # Decided while we were working. The hub no longer wants the bytes, but the signature still counts.
                    contents = {}
                    continue
                self._on_event(Event("dropped", task.label, str(exc)))
                return
            except HubUnreachable as exc:
                if self._stopping.is_set() or time.monotonic() > deadline:
                    self._on_event(Event("failed", task.label, f"could not deliver the result: {exc}"))
                    return
                self._stopping.wait(delay * random.uniform(0.5, 1.5))  # noqa: S311
                delay = min(delay * 2, MAX_BACKOFF)

    def _ballot(self, grant: LeaseGrant, outcome: Outcome) -> VoteRequest:
        """Sign for what this machine ran. Every digest is computed here; none is copied from the hub."""
        assert self._witness is not None
        attestation = Attestation(
            hub=self._client.hub,
            worker=self._identity.id,
            unit=grant.unit.key,
            policy=policy_digest(grant.policy),
            outcome=outcome.digest,
            log=self._witness.view,
        )
        return VoteRequest(vote=Vote.sign(attestation, self._identity), outcome=outcome)

    def _in_use(self) -> set[str]:
        with self._lock:
            units = [task.grant.unit for task in self._tasks.values()]
        return {digest for unit in units for digest in (unit.kernel, *unit.files.values())}

    def _give_back(self, task: _Task, reason: ReleaseReason, detail: str) -> None:
        self._on_event(Event("failed", task.label, printable(f"{reason}: {detail}")))
        request = ReleaseRequest(reason=reason, detail=printable(detail, 2000))
        with contextlib.suppress(HubUnreachable, HubRefused):  # if this fails, the lease expires by itself
            self._client.post(f"/v1/leases/{task.grant.lease}/release", request)

    # --- background ------------------------------------------------------------------------------------

    def _refresh_view(self, *, force: bool = False) -> None:
        assert self._witness is not None
        with self._lock:
            due = force or time.monotonic() - self._witnessed_at > WITNESS_SECONDS
            if due:
                self._witnessed_at = time.monotonic()
        if due:
            self._witness.update()

    def _heartbeats(self) -> None:
        while not self._stopping.wait(self._heartbeat_seconds):
            with self._lock:
                tasks = list(self._tasks.values())
            for task in tasks:
                try:
                    self._client.post(f"/v1/leases/{task.grant.lease}/heartbeat")
                except HubRefused as exc:
                    if exc.status in (403, 404, 410):
                        task.unwanted = str(exc)
                        task.cancel.set()  # stop burning electricity on something nobody needs any more
                except HubUnreachable:
                    pass  # keep computing; an expired lease revives as soon as we get through


class _Declined(Exception):
    """This machine's owner would not want to run this."""
