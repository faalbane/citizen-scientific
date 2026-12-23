"""The hub checking for itself.

Runs certificate checkers, re-executes audited units and settles what volunteers cannot. Uses the same sandbox as a
volunteer's harness, because what it executes is exactly as untrusted.
"""

from __future__ import annotations

import itertools
import logging
import secrets
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from typing import Final, TypeVar

from csci.blobs import BlobError
from csci.dag import checker_unit
from csci.hub.core import Hub, Review
from csci.hub.decisions import Lane
from csci.local import execute_unit
from csci.model import CertificatePolicy, Outcome, Unit
from csci.runtime import selftest
from csci.runtime.errors import HostError
from csci.runtime.sandbox import CompileCache

log = logging.getLogger("csci.referee")

_IDLE_SECONDS: Final = 0.5
_TROUBLE_SECONDS: Final = 30.0

T = TypeVar("T")
Execute = Callable[[Unit, threading.Event], Outcome]


@dataclass(frozen=True)
class _Running:
    review: Review
    interruptible: bool  # a background audit that has to make way as soon as a computation is waiting
    cancel: threading.Event = field(default_factory=threading.Event)


@dataclass(frozen=True)
class _Own:
    """What this machine got when it ran a unit itself."""

    outcome: Outcome
    certifiable: bool = True  # whether the unit's policy could ever accept it


class Referee:
    """Threads that execute what the hub wants to see with its own eyes.

    One thread runs certificate checkers and ``referee_cores`` threads re-execute units. When nothing blocks a computation
    they audit accepted results in the background, and drop that the moment something does. The exception is every fourth
    turn, which belongs to the audits this hub owes. Otherwise somebody who caused a steady stream of disputes could keep
    this machine from ever looking at a result it has promised to check.
    """

    def __init__(self, hub: Hub, *, execute: Execute | None = None, healthy: Callable[[], bool] | None = None) -> None:
        self._hub = hub
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._running: dict[int, _Running] = {}
        self._turn = itertools.count(1)
        self._cache = CompileCache(hub.root / "compiled")
        self._execute = execute or self._in_sandbox
        self._healthy = healthy or self._probe
        lanes: list[Lane] = ["check", *(["execute"] * hub.config.referee_cores)]  # type: ignore[list-item]
        self._threads = [
            threading.Thread(target=self._loop, args=(lane,), name=f"csci-referee-{index}-{lane}", daemon=True)
            for index, lane in enumerate(lanes)
        ]

    def start(self) -> None:
        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            for running in self._running.values():
                running.cancel.set()
        for thread in self._threads:
            thread.join(10)

    @property
    def alive(self) -> bool:
        return all(thread.is_alive() for thread in self._threads)

    def _loop(self, lane: Lane) -> None:
        while not self._stop.is_set():
            pause = _IDLE_SECONDS
            try:
                if self.run_once(lane):
                    pause = 0.0
                if lane == "check":
                    self._make_way()
            except Exception:
                # A full disk, for example, or a bug. Neither may silently end all checking. Say so loudly and keep going.
                log.exception("the referee ran into trouble and tries again in %.0f s", _TROUBLE_SECONDS)
                pause = _TROUBLE_SECONDS
            self._stop.wait(pause)

    def _make_way(self) -> None:
        """Interrupt a background audit if a computation is waiting and every executing thread is busy."""
        if self._hub.blocking_reviews() == 0:
            return
        with self._lock:
            executing = [running for running in self._running.values() if running.review.kind != "check"]
            background = [running for running in executing if running.interruptible]
            if (
                background
                and len(executing) >= self._hub.config.referee_cores
                and not any(running.cancel.is_set() for running in executing)
            ):
                background[0].cancel.set()

    def _next(self, lane: Lane) -> _Running | None:
        """Choose what to do next. Call with the lock held."""
        busy = list(self._running)
        review = self._hub.next_review(lane, busy)
        if review is None:
            return None
        if lane == "execute" and next(self._turn) % 4 == 0 and review.kind != "background":
            audit = self._hub.next_review(lane, busy, background_first=True)
            if audit is not None and audit.kind == "background":
                return _Running(audit, interruptible=False)
        return _Running(review, interruptible=review.kind == "background")

    def run_once(self, lane: Lane) -> bool:
        """Settle one thing, if anything is waiting."""
        with self._lock:
            running = None if self._stop.is_set() else self._next(lane)
            if running is None:
                return False
            self._running[running.review.job] = running
        review, cancel = running.review, running.cancel
        try:
            if review.kind == "check":
                self._check_claims(review, cancel)
            else:
                self._settle(review, cancel)
        except (OSError, sqlite3.OperationalError):
            raise  # this machine is in trouble, which says nothing about the task and must not count against it
        except (HostError, BlobError) as exc:
            if not cancel.is_set():
                log.warning("could not review job %d: %s", review.job, exc)
                self._hub.review_failed(review, _in_public(exc))
        except Exception as exc:
            # Give up on it eventually. If it were tried forever, everything behind it would wait forever.
            log.exception("unexpected error while reviewing job %d", review.job)
            self._hub.review_failed(review, _in_public(exc))
        finally:
            with self._lock:
                del self._running[review.job]
        return True

    # --- execution -------------------------------------------------------------------------------------

    def _in_sandbox(self, unit: Unit, cancel: threading.Event) -> Outcome:
        seconds = self._hub.config.referee_wall_seconds
        result = execute_unit(unit, self._hub.blobs, wall_seconds=seconds, cancel=cancel, cache=self._cache)
        return result.execution.outcome

    def _probe(self) -> bool:
        """Whether this machine still computes what every other machine computes."""
        unit, wasm, files = selftest.probe()
        for data in (wasm, *files.values()):
            self._hub.blobs.put(data)
        return self._in_sandbox(unit, threading.Event()).digest == selftest.GOLDEN_PROBE_OUTCOME

    def _reproduce(self, job: int, result: T, compute: Callable[[], T]) -> None:
        """Before a result of this machine is held against anybody, make sure that this machine is not to blame."""
        if compute() != result or not self._healthy():
            raise HostError("engine", "the hub's own result could not be reproduced")
        log.warning("ruling against a volunteer on job %d", job)

    def _check_claims(self, review: Review, cancel: threading.Event) -> None:
        assert isinstance(review.policy, CertificatePolicy)
        for claim in review.claims:
            # The challenge is drawn after the claim was made, so no claim can have been aimed at it.
            unit = checker_unit(review.unit, review.policy, claim.outcome, secrets.token_hex(32))
            check = partial(self._execute, unit, cancel)
            verdict = check()
            if verdict.status != "ok":
                self._reproduce(review.job, verdict, check)
            self._hub.claim_checked(review, claim, valid=verdict.status == "ok")

    def _settle(self, review: Review, cancel: threading.Event) -> None:
        compute = partial(self._own_result, review, secrets.token_hex(32), cancel)
        own = compute()
        if own.certifiable and self._hub.unit_executed(review, own.outcome, reproduced=False):
            return
        self._reproduce(review.job, own, compute)
        if own.certifiable:
            self._hub.unit_executed(review, own.outcome, reproduced=True)
        elif review.kind == "background":
            # Somebody's claim passed the checker although the kernel cannot produce one that does. A task that is already
            # accepted cannot be declared impossible, so this stays an open audit. It is tried again now and then.
            raise HostError("engine", "the checker rejects even the kernel's own output")
        else:
            self._hub.undecidable(review, "the checker rejects even the kernel's own output")

    def _own_result(self, review: Review, challenge: str, cancel: threading.Event) -> _Own:
        outcome = self._execute(review.unit, cancel)
        if not isinstance(review.policy, CertificatePolicy):
            return _Own(outcome)
        outcome = outcome.certified(review.policy.outputs)
        if outcome.status != "ok":
            return _Own(outcome)
        verdict = self._execute(checker_unit(review.unit, review.policy, outcome, challenge), cancel)
        return _Own(outcome, certifiable=verdict.status == "ok")


def _in_public(exc: Exception) -> str:
    """What may be said about a failure of this machine. A crash report names files, and through them maybe people."""
    if isinstance(exc, HostError):
        return "the sandbox crashed" if exc.code == "crashed" else str(exc)
    return type(exc).__name__
