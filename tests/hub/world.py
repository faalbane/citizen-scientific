"""A hub with simulated volunteers, a fake clock and seeded randomness.

No WebAssembly runs here: ``truth`` stands in for the sandbox as an arbitrary pure function of the unit. Everything else,
including every signature and every database transaction, is the real thing.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Sequence
from pathlib import Path

from csci import Graph, Limits
from csci.canonical import digest_bytes
from csci.evidence import Attestation, Submission, Vote
from csci.hub.config import HubConfig
from csci.hub.core import Hub, Review
from csci.identity import Identity
from csci.model import CertificatePolicy, Manifest, Outcome, Unit, policy_digest
from csci.protocol import LeaseGrant, LeaseReply, LeaseRequest, RegisterRequest, ReleaseRequest, VoteRequest
from csci.runtime.abi import RUNTIME_ID

GIB = 2**30


class Clock:
    def __init__(self) -> None:
        self.time = 1_800_000_000.0

    def __call__(self) -> float:
        return self.time


def output_of(unit: Unit, flavour: str = "") -> bytes:
    return f"{flavour}result of {unit.core_key}".encode()


def outcome_with(output: bytes, *, fuel: int = 1000, name: str = "stdout") -> tuple[Outcome, list[bytes]]:
    outputs = {"stdout": digest_bytes(b""), "stderr": digest_bytes(b""), name: digest_bytes(output)}
    return Outcome(status="ok", reason="exit", exit_code=0, fuel=fuel, outputs=outputs), [output]


def truth(unit: Unit) -> tuple[Outcome, list[bytes]]:
    """What an honest execution of ``unit`` gives. Units whose first argument is "fail" fail, reproducibly."""
    if unit.args[:1] == ["fail"]:
        empty = digest_bytes(b"")
        failed = Outcome(
            status="failed", reason="exit", exit_code=3, fuel=10, outputs={"stdout": empty, "stderr": empty}
        )
        return failed, []
    return outcome_with(output_of(unit))


Behaviour = Callable[[Unit], tuple[Outcome, list[bytes]]]


class World:
    def __init__(self, root: Path, *, seed: int = 0, truth: Behaviour = truth, **config: object) -> None:
        self.rng = random.Random(seed)
        self.clock = Clock()
        self.root = root
        self.truth = truth
        if not (root / "hub.pem").exists():
            Hub.create(root, "Test hub")
        self.config = HubConfig(**{"min_free_bytes": 0, "idle_audits": False, **config})  # type: ignore[arg-type]
        self.hub = self.open()
        self.scientist = Identity.from_seed(b"s" * 32)
        self.hub.authorize(self.scientist.id, "tests")
        self.people: dict[str, Identity] = {}
        self._networks: dict[str, str] = {}

    def open(self) -> Hub:
        return Hub(self.root, self.config, clock=self.clock, rng=self.rng, durable=False)

    def restart(self) -> None:
        self.hub.close()
        self.hub = self.open()
        self.hub.wake_up()

    # --- scientist -------------------------------------------------------------------------------------

    def submit(self, graph: Graph) -> str:
        self.supply(graph)
        return self.submit_manifest(graph.manifest())

    def supply(self, graph: Graph) -> None:
        for data in graph.blobs.values():
            self.hub.supplied(self.scientist.id, self.hub.blobs.put(data))

    def submit_manifest(self, manifest: Manifest) -> str:
        submission = Submission(hub=self.hub.id, manifest=manifest.digest)
        return self.hub.submit(
            self.scientist.id, manifest, self.scientist.sign_object("submission", submission.to_wire())
        )

    # --- volunteers ------------------------------------------------------------------------------------

    def join(self, name: str, *, network: str = "", approved: bool = False, streak: int = 0) -> Identity:
        """A new volunteer, on a network of their own unless told otherwise. ``streak`` fakes an honest past."""
        identity = Identity.from_seed(digest_bytes(name.encode()).encode()[7:39])
        self.people[name] = identity
        self._networks[identity.id] = network or f"network of {name}"
        self.hub.register(identity.id, RegisterRequest(name=name, platform="other"), self._networks[identity.id])
        if approved:
            self.hub.approve(identity.id)
        if streak:
            with self.hub.db.write() as tx:
                tx.execute("UPDATE workers SET streak = ?, accepted = ? WHERE id = ?", (streak, streak, identity.id))
        return identity

    def ask(self, who: Identity, slots: int = 1, *, memory: int = 4 * GIB) -> LeaseReply:
        request = LeaseRequest(slots=slots, memory_bytes=memory, runtime=RUNTIME_ID)
        return self.hub.lease(who.id, request, self._networks[who.id])

    def lease(self, who: Identity, slots: int = 1, *, memory: int = 4 * GIB) -> list[LeaseGrant]:
        return self.ask(who, slots, memory=memory).leases

    def answer(self, who: Identity, grant: LeaseGrant, behaviour: Behaviour | None = None) -> None:
        """Compute (or make up) an outcome, upload it and vote for it."""
        outcome, outputs = (behaviour or self.truth)(grant.unit)
        self.answer_with(who, grant, outcome, outputs)

    def answer_with(self, who: Identity, grant: LeaseGrant, outcome: Outcome, outputs: list[bytes]) -> None:
        if isinstance(grant.policy, CertificatePolicy):
            outcome = outcome.certified(grant.policy.outputs)
        for data in outputs:
            assert len(data) <= self.hub.upload_allowance(who.id, grant.lease, digest_bytes(data))
            self.hub.uploaded(who.id, grant.lease, self.hub.blobs.put(data), len(data))
        self.hub.vote(who.id, grant.lease, self.ballot(who, grant, outcome))

    def ballot(self, who: Identity, grant: LeaseGrant, result: Outcome, /, **changes: object) -> VoteRequest:
        with self.hub.db.read() as tx:
            view = self.hub.log.view(tx, self.hub.log.size(tx))
        assert view is not None
        fields = {
            "hub": self.hub.id,
            "worker": who.id,
            "unit": grant.unit.key,
            "policy": policy_digest(grant.policy),
            "outcome": result.digest,
            "log": view,
        }
        attestation = Attestation(**{**fields, **changes})  # type: ignore[arg-type]
        return VoteRequest(vote=Vote.sign(attestation, who), outcome=result)

    def work(self, who: Identity, behaviour: Behaviour | None = None) -> int:
        """Take and answer everything on offer. Returns how many tasks that was."""
        done = 0
        while grants := self.lease(who):
            for grant in grants:
                self.answer(who, grant, behaviour)
                done += 1
        return done

    def give_up(self, who: Identity, grant: LeaseGrant, reason: str = "crashed") -> None:
        self.hub.release(who.id, grant.lease, ReleaseRequest.from_wire({"reason": reason, "detail": "simulated"}))

    # --- referee ---------------------------------------------------------------------------------------

    def referee(
        self, limit: int = 10**9, *, check: Callable[[Review, Outcome], bool] | None = None, broken: bool = False
    ) -> int:
        """Do up to ``limit`` things that are waiting for the referee."""
        done = 0
        while done < limit:
            review = self.hub.next_review("check") or self.hub.next_review("execute")
            if review is None:
                break
            done += 1
            if broken:
                self.hub.review_failed(review, "simulated")
            elif review.kind == "check":
                for claim in review.claims:
                    self.hub.claim_checked(review, claim, valid=check(review, claim.outcome) if check else True)
            else:
                outcome, outputs = self.truth(review.unit)
                for data in outputs:
                    self.hub.blobs.put(data)
                if isinstance(review.policy, CertificatePolicy):
                    outcome = outcome.certified(review.policy.outputs)
                self.hub.unit_executed(review, outcome, reproduced=True)
        return done

    def pass_time(self, seconds: float) -> None:
        """Let time go by with the hub running, as opposed to jumping ahead."""
        while seconds > 0:
            step = min(seconds, 20.0)
            self.clock.time += step
            seconds -= step
            self.hub.tick()

    # --- looking ---------------------------------------------------------------------------------------

    def one(self, query: str, *bind: object) -> object:
        with self.hub.db.read() as tx:
            row = tx.execute(query, bind).fetchone()
        return None if row is None else row[0]

    def rows(self, query: str, *bind: object) -> list[tuple[object, ...]]:
        with self.hub.db.read() as tx:
            return [tuple(row) for row in tx.execute(query, bind)]

    def run_state(self, run: str) -> object:
        return self.one("SELECT state FROM runs WHERE id = ?", run)

    def node_states(self, run: str) -> dict[object, object]:
        return {row[0]: row[1] for row in self.rows("SELECT id, state FROM nodes WHERE run = ?", run)}


def simple_graph(tasks: int = 1, *, name: str = "simple", args: Sequence[object] = (), **options: object) -> Graph:
    graph = Graph(name)
    kernel = graph.kernel("k", b"kernel")
    for index in range(tasks):
        graph.task(f"t{index}", kernel, args=[*map(str, args), index], **options)  # type: ignore[arg-type]
    return graph


__all__ = ["GIB", "Clock", "Limits", "World", "outcome_with", "output_of", "simple_graph", "truth"]
