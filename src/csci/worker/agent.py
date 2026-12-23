"""The volunteer harness: fetch work, run it in the sandbox, sign what came out.

The harness itself never executes anything it received. It holds the signing key and the network connection, and hands
each task to a disposable sandbox process that has neither.

Networks fail, laptops sleep, disks fill up and hubs restart. Whatever could pass is therefore tried again. Once a result
has been computed, it is lost only if the volunteer says stop, if the hub signs that it does not want it, or if hours of
trying did not help.
"""

from __future__ import annotations

import contextlib
import random
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Final, Literal

from pydantic import ValidationError

from csci.blobs import BlobMismatch, BlobMissing, BlobStore, BlobTooLarge, on_disk
from csci.client import MAX_WORK_BYTES, HubClient, HubRefused, HubUnreachable, printable
from csci.evidence import Attestation, Vote
from csci.identity import Identity
from csci.model import CertificatePolicy, Outcome, policy_digest
from csci.protocol import (
    MAX_SLOTS,
    LeaseGrant,
    LeaseReply,
    LeaseRequest,
    RegisterRequest,
    ReleaseReason,
    ReleaseRequest,
    VoteRequest,
)
from csci.runtime import sandbox
from csci.runtime.abi import RUNTIME_ID
from csci.runtime.errors import HostError
from csci.runtime.sandbox import CompileCache, SandboxResult, memory_needed
from csci.worker.disk import COMPILED_SHARE, Shelf
from csci.worker.platform import platform_name
from csci.worker.witness import Witness

MIB: Final = 2**20
MAX_KERNEL_BYTES: Final = 64 * MIB
WITNESS_SECONDS: Final = 60.0
DOWNLOAD_SECONDS: Final = 900.0  # how long to keep trying to get an input
DELIVERY_SECONDS: Final = 6 * 3600.0  # how long to keep trying to hand in a finished result
MAX_BACKOFF: Final = 300.0
LONGEST_WAIT: Final = 3600.0  # what a hub may ask for; longer would look as if this harness had died
MAX_DAMAGED: Final = 3  # copies of a file that are not what was asked for, before giving up on it
CACHE_ATTEMPTS: Final = 3

# The hub knows this lease no longer, or does not want its result from us.
_NOT_WANTED: Final = frozenset({403, 404, 410})

EventKind = Literal["started", "counted", "dropped", "failed", "waiting", "offline", "online"]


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
    disk_bytes: int = 2048 * MIB  # for everything on the disk together; see csci.worker.disk
    max_input_bytes: int = 1024 * MIB  # for one task
    task_seconds: float = 6 * 3600.0
    max_tasks: int | None = None
    until_idle: bool = False


@dataclass(eq=False)
class _Task:
    grant: LeaseGrant
    cancel: threading.Event = field(default_factory=threading.Event)
    unwanted: str = ""  # why the hub told us to stop, if it did
    memory_bytes: int = field(init=False)  # what it needs, and later what its results take
    held_bytes: int = 0  # results that wait to be delivered

    def __post_init__(self) -> None:
        unit, sizes = self.grant.unit, self.grant.sizes
        inputs = sum(sizes.get(digest, 0) for digest in set(unit.files.values()))
        self.memory_bytes = memory_needed(unit.limits, sizes.get(unit.kernel, 0), inputs)

    @property
    def label(self) -> str:
        return self.grant.unit.key.removeprefix("sha256:")[:12]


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
        compiled: Path | None = None,
        on_event: Callable[[Event], None] = lambda _: None,
    ) -> None:
        """``cache`` must not be in use by another harness. ``compiled``, by default a part of it, may be."""
        self._client = client
        self._identity = identity
        self._options = options
        self._store = BlobStore(cache / "blobs")
        self._shelf = Shelf(self._store, options.disk_bytes, options.slots)
        self._compiled = CompileCache(compiled or cache / "compiled", max_bytes=options.disk_bytes // COMPILED_SHARE)
        self._state = state
        self._on_event = on_event
        self._draining = threading.Event()
        self._stopping = threading.Event()
        self._wake = threading.Event()
        self._heartbeat_seconds = 20.0
        self._witness: Witness | None = None
        self._fatal: BaseException | None = None
        # Shared between threads, and only touched while holding the lock.
        self._lock = threading.Lock()
        self._memory_freed = threading.Condition(self._lock)
        self._memory_used = 0
        self._waiting_for_memory: list[_Task] = []
        self._tasks: dict[str, _Task] = {}
        self._witnessed_at = 0.0
        self._offline = False
        self._setbacks = 0
        self._rest_until = 0.0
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
        self._heartbeat_seconds = float(min(info.heartbeat_seconds, LONGEST_WAIT))
        self._client.post("/v1/workers", RegisterRequest(name=self._options.name, platform=platform_name()))
        self._shelf.tidy()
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
        backoff, granted = 1.0, 0
        while True:
            with self._lock:
                running = len(self._tasks)
                reserved = sum(task.memory_bytes for task in self._tasks.values())
                rest = self._rest_until - time.monotonic()
            free = self._options.slots - running
            if self._options.max_tasks is not None:
                free = min(free, self._options.max_tasks - granted)
            if self._draining.is_set() or free <= 0:
                if running == 0:
                    return
                self._pause(3600)
                continue
            if rest > 0:
                self._pause(rest)
                continue
            try:
                reply = self._ask(free, self._options.memory_bytes - reserved)
            except HubUnreachable as exc:
                self._connection(str(exc))
                self._pause(backoff * random.uniform(0.5, 1.5))  # noqa: S311
                backoff = min(backoff * 2, MAX_BACKOFF)
                continue
            self._connection()
            backoff = 1.0
            for grant in reply.leases:
                if self._draining.is_set():  # told to stop while the hub was answering
                    self._release(grant, "shutdown")
                else:
                    granted += 1
                    self._start(pool, grant)
            if not reply.leases:
                if self._options.until_idle and running == 0 and reply.drained:
                    return
                why = "; ".join(f"{count} {reason}" for reason, count in reply.waiting.items())
                self._on_event(Event("waiting", detail=printable(why)))
                self._pause(min(max(1, reply.retry_after), LONGEST_WAIT) * random.uniform(0.8, 1.4))  # noqa: S311

    def _pause(self, seconds: float) -> None:
        """Wait, but not longer than until something happens."""
        self._wake.wait(seconds)
        self._wake.clear()

    def _ask(self, slots: int, memory: int) -> LeaseReply:
        """Ask for as many tasks as fit side by side, or failing that for one that may use everything left."""
        reply = self._lease(slots, memory // slots)
        if not reply.leases and slots > 1:
            return self._lease(1, memory)
        return reply

    def _lease(self, slots: int, memory: int) -> LeaseReply:
        slots = min(slots, MAX_SLOTS)
        request = LeaseRequest(slots=slots, memory_bytes=max(memory, 0), runtime=RUNTIME_ID)
        try:
            reply = LeaseReply.from_wire(self._client.post("/v1/leases", request, MAX_WORK_BYTES))
        except ValidationError as exc:
            raise HubUnreachable("the hub handed out something that this version of csci cannot read") from exc
        leases = {grant.lease for grant in reply.leases}
        with self._lock:
            repeated = len(leases) < len(reply.leases) or not leases.isdisjoint(self._tasks)
        if repeated or len(leases) > slots:
            raise HubUnreachable("the hub handed out more than it was asked for")
        return reply

    def _start(self, pool: ThreadPoolExecutor, grant: LeaseGrant) -> None:
        task = _Task(grant)
        with self._lock:
            self._tasks[grant.lease] = task
            if self._stopping.is_set():  # abandon() came too early to see this task
                task.cancel.set()
        self._on_event(Event("started", task.label))

        def done(future: Future[None]) -> None:
            with self._lock:
                self._tasks.pop(grant.lease, None)
            error = future.exception()
            if error is not None:
                self._fail(error)
            self._wake.set()

        pool.submit(self._work, task).add_done_callback(done)

    def _fail(self, error: BaseException) -> None:
        """Something is wrong that waiting will not cure. Stop everything and let :meth:`run` raise it."""
        self._fatal = self._fatal or error
        self.abandon()

    def _setback(self) -> None:
        """Rest after a task that came to nothing, longer and longer if that keeps happening.

        The next task would often fare the same. And a hub that hands out nothing but trouble must not be able to keep this
        computer busy with it.
        """
        with self._lock:
            rest = min(2.0 ** min(self._setbacks, 10), MAX_BACKOFF) * random.uniform(0.5, 1.5)  # noqa: S311
            self._rest_until = time.monotonic() + rest
            self._setbacks += 1

    def _connection(self, trouble: str = "") -> None:
        """Tell the volunteer when the hub cannot be reached and when it can be again, once each."""
        with self._lock:
            changed = self._offline != bool(trouble)
            self._offline = bool(trouble)
        if changed:
            self._on_event(Event("offline" if trouble else "online", detail=trouble))

    # --- one task --------------------------------------------------------------------------------------

    def _work(self, task: _Task) -> None:
        started = sandbox.awake()
        try:
            try:
                result = self._compute(task)
            finally:
                self._shelf.release(task.grant.lease)  # it needs its files no longer, and delivering may take hours
            self._deliver(task, result, sandbox.awake() - started)
        except _Declined as exc:
            self._give_back(task, "declined", str(exc))
        except HostError as exc:
            if task.cancel.is_set():
                self._interrupted(task)
            else:
                self._give_back(task, exc.code, exc.message, private=exc.code == "crashed")
        except (OSError, MemoryError) as exc:  # a full disk, for example; no fault of the task, so we may get it again
            problem = str(exc) or type(exc).__name__
            self._give_back(task, "cancelled", f"this computer has a problem: {problem}", private=True)
        finally:
            self._use_memory(-task.held_bytes)

    def _compute(self, task: _Task) -> SandboxResult:
        self._accept_locally(task)
        if not self._shelf.reserve(task.grant.lease, task.grant.sizes, task.cancel.is_set):
            raise HostError("cancelled", "stopped before it began")
        for _ in range(CACHE_ATTEMPTS):
            try:
                self._fetch(task)
                with self._memory_for(task):
                    result = self._execute(task)
                    task.memory_bytes = task.held_bytes = sum(map(len, result.execution.outputs.values()))
                    self._use_memory(task.held_bytes)  # until they are delivered
                    return result
            except (BlobMissing, BlobMismatch):
                pass  # damaged on the disk, or deleted by somebody: fetch it again
        raise _Declined("its inputs do not survive in the cache")

    def _accept_locally(self, task: _Task) -> None:
        """The hub does not get to decide what this computer puts up with."""
        unit, sizes = task.grant.unit, task.grant.sizes
        if unit.runtime != RUNTIME_ID:
            raise _Declined(f"needs runtime {unit.runtime}")
        if sizes.keys() != {unit.kernel, *unit.files.values()}:
            raise _Declined("the hub does not say how large its files are")
        space = sum(map(on_disk, sizes.values()))
        if sizes[unit.kernel] > MAX_KERNEL_BYTES or sum(sizes.values()) > self._options.max_input_bytes:
            raise _Declined("its files are larger than allowed here")
        if space > self._shelf.max_input_bytes:
            raise _Declined("its files need more space on the disk than allowed here")
        if task.memory_bytes > self._options.memory_bytes:
            raise _Declined("needs more memory than allowed here")

    def _fetch(self, task: _Task) -> None:
        """Download what is not here yet."""
        for digest, size in sorted(task.grant.sizes.items()):
            self._shelf.fetch(digest, partial(self._download, task, digest, size), task.cancel.is_set)
            if task.cancel.is_set():
                raise HostError("cancelled", "stopped while downloading")
            if self._store.size(digest) != size:  # everything has been reckoned with what the hub said
                raise _Declined("the hub gave a wrong size for one of its files")

    def _download(self, task: _Task, digest: str, size: int) -> None:
        """Get one file, however often the network fails for a while."""
        deadline, delay, damaged = sandbox.awake() + DOWNLOAD_SECONDS, 1.0, 0
        while not task.cancel.is_set():
            try:
                self._client.download(digest, self._store, size, task.cancel)
                self._connection()
                return
            except (BlobMismatch, BlobTooLarge):  # the login page of a wireless network, for example
                damaged += 1
                if damaged == MAX_DAMAGED:
                    raise _Declined(f"{digest} arrived damaged {damaged} times") from None
            except HubUnreachable as exc:
                if sandbox.awake() > deadline:
                    raise _Declined(f"could not fetch its inputs: {exc}") from None
                if not task.cancel.is_set() and not isinstance(exc, HubRefused):  # it is there, only the file is not
                    self._connection(str(exc))
            task.cancel.wait(delay * random.uniform(0.5, 1.5))  # noqa: S311
            delay = min(delay * 2, 60.0)

    @contextlib.contextmanager
    def _memory_for(self, task: _Task) -> Iterator[None]:
        """Hold a task back until it fits next to the ones that are executing.

        The limit is the volunteer's. Whatever the hub hands out at the same time, this is what keeps it. Tasks wait in a line,
        or many small ones would keep a large one from ever starting.
        """
        need = task.memory_bytes
        with self._memory_freed:
            self._waiting_for_memory.append(task)
            try:
                while not task.cancel.is_set() and (
                    self._waiting_for_memory[0] is not task or self._memory_used + need > self._options.memory_bytes
                ):
                    self._memory_freed.wait(1.0)
                if task.cancel.is_set():
                    raise HostError("cancelled", "stopped before it began")
                self._memory_used += need
            finally:
                self._waiting_for_memory.remove(task)
                self._memory_freed.notify_all()
        try:
            yield
        finally:
            self._use_memory(-need)

    def _use_memory(self, amount: int) -> None:
        with self._memory_freed:
            self._memory_used += amount
            self._memory_freed.notify_all()

    def _execute(self, task: _Task) -> SandboxResult:
        unit = task.grant.unit
        contents = {digest: self._store.get(digest) for digest in set(unit.files.values())}
        files = {path: contents[digest] for path, digest in unit.files.items()}
        result = sandbox.run(
            unit,
            self._store.get(unit.kernel),
            files,
            wall_seconds=self._options.task_seconds,
            cancel=task.cancel,
            cache=self._compiled,
        )
        self._shelf.keep(result.execution.outputs.values())
        return result

    def outcome_to_report(self, grant: LeaseGrant, result: SandboxResult) -> Outcome:
        outcome = result.execution.outcome
        if isinstance(grant.policy, CertificatePolicy):
            return outcome.certified(grant.policy.outputs)
        return outcome

    def _deliver(self, task: _Task, result: SandboxResult, seconds: float) -> None:
        """Upload and vote, patiently: the work is done, and the network may take its time."""
        outcome, contents = self.outcome_to_report(task.grant, result), result.execution.outputs
        missing = {digest: contents[name] for name, digest in outcome.outputs.items() if contents[name]}
        deadline, delay = sandbox.awake() + DELIVERY_SECONDS, 1.0
        while True:
            try:
                self._hand_in(task, outcome, missing)
                break
            except (HubUnreachable, OSError) as exc:  # OSError: the log's checkpoint did not fit on the disk
                trouble = str(exc)
                if isinstance(exc, HubUnreachable) and not task.cancel.is_set():
                    self._connection(trouble)
            except HubRefused as exc:
                if exc.status in _NOT_WANTED:
                    task.unwanted = str(exc)
                    self._interrupted(task)
                else:
                    self._give_back(task, "declined", f"the hub refused the result: {exc}")
                return
            if sandbox.awake() > deadline:
                self._on_event(Event("failed", task.label, f"could not deliver the result: {trouble}"))
                return
            if task.cancel.wait(delay * random.uniform(0.5, 1.5)):  # noqa: S311
                if task.unwanted and not missing and self._has_arrived(task, outcome):
                    break
                self._interrupted(task)
                return
            delay = min(delay * 2, MAX_BACKOFF)
        self._connection()
        with self._lock:
            self.finished += 1
            self._setbacks = 0
        self._on_event(Event("counted", task.label, "", seconds))

    def _hand_in(self, task: _Task, outcome: Outcome, missing: dict[str, bytes]) -> None:
        """One attempt. Everything here can be repeated; ``missing`` shrinks with every output that has arrived."""
        lease = f"/v1/leases/{task.grant.lease}"
        for digest, data in list(missing.items()):
            self._client.upload(f"{lease}/outputs", data, task.cancel)
            del missing[digest]
        self._refresh_view()
        self._client.post(f"{lease}/result", self._ballot(task.grant, outcome))

    def _has_arrived(self, task: _Task, outcome: Outcome) -> bool:
        """Whether the hub wants nothing more from us because it already has this result, and only its answer got lost."""
        try:
            self._client.post(f"/v1/leases/{task.grant.lease}/result", self._ballot(task.grant, outcome))
        except (HubUnreachable, HubRefused):
            return False
        return True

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

    def _interrupted(self, task: _Task) -> None:
        """A task was stopped: by the hub, which does not need it any more, or by the volunteer."""
        if task.unwanted:
            self._setback()
            self._on_event(Event("dropped", task.label, task.unwanted))
        else:
            self._on_event(Event("failed", task.label, "stopped before it was finished"))
            self._release(task.grant, "shutdown")

    def _give_back(self, task: _Task, reason: ReleaseReason, detail: str, *, private: bool = False) -> None:
        """Return a task that this computer could not finish.

        ``private`` details may name files on this computer, and with them its owner. They are not for the hub.
        """
        self._setback()
        why = (
            detail if len(detail) <= 400 else f"... {detail[-400:]}"
        )  # the last lines of a traceback say what happened
        self._on_event(Event("failed", task.label, printable(f"{reason}: {why}")))
        self._release(task.grant, reason, "" if private else detail)

    def _release(self, grant: LeaseGrant, reason: ReleaseReason, detail: str = "") -> None:
        request = ReleaseRequest(reason=reason, detail=printable(detail, 2000))
        with contextlib.suppress(HubUnreachable, HubRefused):  # if this fails, the lease expires by itself
            self._client.post(f"/v1/leases/{grant.lease}/release", request)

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
        try:
            while not self._stopping.wait(self._heartbeat_seconds):
                with self._lock:
                    tasks = list(self._tasks.values())
                for task in tasks:
                    self._beat(task)
        except BaseException as exc:
            # If this thread ended quietly, the harness would keep computing while all of its leases expire.
            self._fail(exc)

    def _beat(self, task: _Task) -> None:
        """Tell the hub that we are still at it, and hear whether it still needs us to be."""
        try:
            self._client.post(f"/v1/leases/{task.grant.lease}/heartbeat")
        except HubUnreachable:
            pass  # keep computing; an expired lease revives as soon as we get through
        except HubRefused as exc:
            if exc.status in _NOT_WANTED:
                task.unwanted = str(exc)
                task.cancel.set()  # stop burning electricity on something nobody needs any more


class _Declined(Exception):
    """This machine's owner would not want to run this."""
