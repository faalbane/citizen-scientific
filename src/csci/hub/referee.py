"""The hub checking for itself.

Runs certificate checkers, re-executes audited units and settles what volunteers cannot. Uses the same sandbox as a
volunteer's harness, because what it executes is exactly as untrusted.
"""

from __future__ import annotations

import itertools
import logging
import secrets
import threading
from collections.abc import Callable
from typing import Final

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

Execute = Callable[[Unit, threading.Event], Outcome]


class Referee:
    """Threads that execute what the hub wants to see with its own eyes.

    One thread runs certificate checkers and ``referee_cores`` threads re-execute units. When nothing blocks a computation
    they audit accepted results in the background, and drop that the moment something does.
    """

    def __init__(self, hub: Hub, *, execute: Execute | None = None, healthy: Callable[[], bool] | None = None) -> None:
        self._hub = hub
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._running: dict[int, tuple[Review, threading.Event]] = {}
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
            for _, cancel in self._running.values():
                cancel.set()
        for thread in self._threads:
            thread.join(10)

    @property
    def alive(self) -> bool:
        return all(thread.is_alive() for thread in self._threads)

    def _loop(self, lane: Lane) -> None:
        while not self._stop.is_set():
            try:
                worked = self.run_once(lane)
                if lane == "check":
                    self._make_way()
            except Exception:
                # A bug here must not silently end all checking. Say so loudly and keep going.
                log.exception("the referee hit an unexpected error")
                worked = False
            if not worked:
                self._stop.wait(_IDLE_SECONDS)

    def _make_way(self) -> None:
        """Interrupt a background audit if a computation is waiting and every executing thread is busy."""
        if self._hub.blocking_reviews() == 0:
            return
        with self._lock:
            executing = [(review, cancel) for review, cancel in self._running.values() if review.kind != "check"]
            background = [cancel for review, cancel in executing if review.kind == "background"]
            if (
                background
                and len(executing) >= self._hub.config.referee_cores
                and not any(c.is_set() for c in background)
            ):
                background[0].set()

    def run_once(self, lane: Lane) -> bool:
        """Settle one thing, if anything is waiting."""
        cancel = threading.Event()
        with self._lock:
            # Every fourth turn goes to audits we owe, so that a steady stream of disputes cannot postpone them forever.
            owed_first = lane == "execute" and next(self._turn) % 4 == 0
            review = self._hub.next_review(lane, list(self._running), background_first=owed_first)
            if review is None:
                return False
            self._running[review.job] = (review, cancel)
        try:
            if review.kind == "check":
                self._check_claims(review, cancel)
            else:
                self._settle(review, cancel)
        except (HostError, BlobError) as exc:
            if not cancel.is_set():
                log.warning("could not review job %d: %s", review.job, exc)
                self._hub.review_failed(review, str(exc))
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

    def _accepts(self, unit: Unit, policy: CertificatePolicy, claim: Outcome, cancel: threading.Event) -> bool:
        # The challenge is drawn after the claim was made, so no claim can have been aimed at it.
        return self._execute(checker_unit(unit, policy, claim, secrets.token_hex(32)), cancel).status == "ok"

    def _check_claims(self, review: Review, cancel: threading.Event) -> None:
        assert isinstance(review.policy, CertificatePolicy)
        for claim in review.claims:
            valid = self._accepts(review.unit, review.policy, claim.outcome, cancel)
            self._hub.claim_checked(review, claim, valid=valid)

    def _settle(self, review: Review, cancel: threading.Event) -> None:
        outcome = self._own_result(review, cancel)
        if outcome is None:
            return
        if self._hub.contradicts_volunteers(review, outcome):
            # Before calling anybody wrong, make sure it is not this machine that is broken.
            if self._own_result(review, cancel) != outcome or not self._healthy():
                log.error("this machine gives unstable results; not overruling volunteers on job %d", review.job)
                raise HostError("engine", "the hub's own result could not be reproduced")
            log.warning("overruling volunteers on job %d", review.job)
        self._hub.unit_executed(review, outcome)

    def _own_result(self, review: Review, cancel: threading.Event) -> Outcome | None:
        outcome = self._execute(review.unit, cancel)
        if not isinstance(review.policy, CertificatePolicy):
            return outcome
        certified = outcome.certified(review.policy.outputs)
        if certified.status == "ok" and not self._accepts(review.unit, review.policy, certified, cancel):
            self._hub.undecidable(review, "the checker rejects even the kernel's own output")
            return None
        return certified
