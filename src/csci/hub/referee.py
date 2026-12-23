"""The hub checking for itself.

Runs certificate checkers, re-executes audited units and settles what volunteers cannot. Uses the same sandbox as a
volunteer's harness, because what it executes is exactly as untrusted.
"""

from __future__ import annotations

import logging
import secrets
import threading
from collections.abc import Callable
from typing import Final

from csci.blobs import BlobError, BlobStore
from csci.dag import checker_unit
from csci.hub.core import Hub, Review
from csci.local import execute_unit
from csci.model import CertificatePolicy, Outcome, Unit
from csci.runtime import selftest
from csci.runtime.errors import HostError
from csci.runtime.sandbox import CompileCache

log = logging.getLogger("csci.referee")

_IDLE_SECONDS: Final = 0.5

Execute = Callable[[Unit], Outcome]


class Referee:
    """Worker threads that execute what the hub wants to see with its own eyes."""

    def __init__(self, hub: Hub, *, execute: Execute | None = None, healthy: Callable[[], bool] | None = None) -> None:
        self._hub = hub
        self._stop = threading.Event()
        self._busy: set[int] = set()
        self._lock = threading.Lock()
        self._cache = CompileCache(hub.root / "compiled")
        self._execute = execute or self._in_sandbox
        self._healthy = healthy or self._probe
        self._threads = [
            threading.Thread(target=self._loop, name=f"csci-referee-{index}", daemon=True)
            for index in range(hub.config.referee_cores)
        ]

    def start(self) -> None:
        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(10)

    @property
    def alive(self) -> bool:
        return all(thread.is_alive() for thread in self._threads)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                worked = self.run_once()
            except Exception:
                # A bug here must not silently end all checking. Say so loudly and keep going.
                log.exception("the referee hit an unexpected error")
                worked = False
            if not worked:
                self._stop.wait(_IDLE_SECONDS)

    def run_once(self) -> bool:
        """Settle one thing, if anything is waiting."""
        with self._lock:
            review = self._hub.next_review(self._busy)
            if review is None:
                return False
            self._busy.add(review.job)
        try:
            if review.kind == "check":
                self._check_claims(review)
            else:
                self._settle(review)
        except (HostError, BlobError) as exc:
            if not self._stop.is_set():
                log.warning("could not review job %d: %s", review.job, exc)
                self._hub.review_failed(review, str(exc))
        finally:
            with self._lock:
                self._busy.discard(review.job)
        return True

    # --- execution -------------------------------------------------------------------------------------

    def _in_sandbox(self, unit: Unit) -> Outcome:
        blobs: BlobStore = self._hub.blobs
        seconds = self._hub.config.referee_wall_seconds
        result = execute_unit(unit, blobs, wall_seconds=seconds, cancel=self._stop, cache=self._cache)
        return result.execution.outcome

    def _probe(self) -> bool:
        """Whether this machine still computes what every other machine computes."""
        unit, wasm, files = selftest.probe()
        for data in (wasm, *files.values()):
            self._hub.blobs.put(data)
        return self._in_sandbox(unit).digest == selftest.GOLDEN_PROBE_OUTCOME

    def _accepts(self, unit: Unit, policy: CertificatePolicy, claim: Outcome, challenge: str) -> bool:
        return self._execute(checker_unit(unit, policy, claim, challenge)).status == "ok"

    def _check_claims(self, review: Review) -> None:
        assert isinstance(review.policy, CertificatePolicy)
        for claim in review.claims:
            challenge = secrets.token_hex(32)  # drawn after the claim was made, so it cannot have been aimed at
            valid = self._accepts(review.unit, review.policy, claim.outcome, challenge)
            self._hub.claim_checked(review, claim, valid=valid, challenge=challenge)
            if valid:
                return

    def _settle(self, review: Review) -> None:
        outcome = self._own_result(review)
        if outcome is None:
            return
        if self._hub.contradicts_volunteers(review, outcome):
            # Before calling anybody wrong, make sure it is not this machine that is broken.
            if self._own_result(review) != outcome or not self._healthy():
                log.error("this machine gives unstable results; not overruling volunteers on job %d", review.job)
                raise HostError("engine", "the hub's own result could not be reproduced")
            log.warning("overruling volunteers on job %d", review.job)
        self._hub.unit_executed(review, outcome)

    def _own_result(self, review: Review) -> Outcome | None:
        outcome = self._execute(review.unit)
        if not isinstance(review.policy, CertificatePolicy):
            return outcome
        certified = outcome.certified(review.policy.outputs)
        if certified.status == "ok" and not self._accepts(review.unit, review.policy, certified, secrets.token_hex(32)):
            self._hub.undecidable(review, "the checker rejects even the kernel's own output")
            return None
        return certified
