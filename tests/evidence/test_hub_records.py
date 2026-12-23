"""What a real hub writes down after volunteers did their worst, read over its HTTP interface."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import httpx
import pytest

from csci import Graph, quorum
from csci.blobs import BlobStore
from csci.bundle import BundleError, export_bundle
from csci.checkpoint import Checkpoint, retracted_digest
from csci.client import HubClient, KnownHubs
from csci.dag import checker_unit
from csci.evidence import EMPTY_VIEW, LogView
from csci.hub.app import create_app
from csci.hub.core import HubError, Review
from csci.identity import Identity
from csci.model import CertificatePolicy, Outcome, Unit
from csci.runtime import engine
from csci.verify import Report
from csci.worker.witness import LogTampered, Witness
from tests.conftest import shared_engine
from tests.evidence.conftest import Bench
from tests.evidence.forge import OTHER_HUB, SMALL, TRACE, Parts, chain, factoring, u32
from tests.evidence.test_forgery import sloppy
from tests.hub.world import World, outcome_with

Result = tuple[Outcome, list[bytes]]


class InProcess(httpx.BaseTransport):
    """Hands requests to the hub's application, without a network or a server in between."""

    def __init__(self, world: World) -> None:
        self._world = world

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        async def ask() -> httpx.Response:
            inner = httpx.ASGITransport(create_app(self._world.hub))
            answer = await inner.handle_async_request(
                httpx.Request(request.method, request.url, headers=request.headers, content=request.read())
            )
            return httpx.Response(
                answer.status_code, headers=answer.headers, stream=httpx.ByteStream(await answer.aread())
            )

        return asyncio.run(ask())


class Scene(World):
    """A hub with simulated volunteers, except that kernels and checkers really run."""

    def __init__(self, root: Path, bench: Bench, **config: object) -> None:
        super().__init__(root / "hub", truth=self.compute, **config)
        self._files, self._bench = root, bench

    def compute(self, unit: Unit) -> Result:
        blobs = self.hub.blobs
        files = {path: blobs.get(digest) for path, digest in unit.files.items()}
        prepared = shared_engine(unit.limits.memory_bytes)
        execution = engine.execute(unit, blobs.get(unit.kernel), files, engine=prepared)
        return execution.outcome, list(execution.outputs.values())

    def check(self, review: Review, claim: Outcome) -> bool:
        assert isinstance(review.policy, CertificatePolicy)
        return self.compute(checker_unit(review.unit, review.policy, claim, "00" * 32))[0].status == "ok"

    def finish(self, run: str, *people: Identity) -> None:
        """Honest work until the run is over."""
        for _ in range(20):
            for who in people:
                self.work(who)
            self.referee(check=self.check)
            if self.run_state(run) != "running":
                return
        raise AssertionError(f"still {self.node_states(run)}")

    def client(self) -> HubClient:
        """Somebody without an identity, who trusts the key that this hub has now."""
        known = KnownHubs(self._files / f"known-{self.hub.id[8:16]}.json")
        return HubClient("http://hub.example", known, http=httpx.Client(transport=InProcess(self)))

    def export(self, run: str) -> Parts:
        path = self._files / f"{run}.zip"
        export_bundle(self.client(), run, path, BlobStore(self._files / "scratch"))
        return Parts.read(path)

    def verify(self, bundle: Parts, **options: object) -> Report:
        return self._bench.verify(bundle, **{"hub_key": self.hub.id, **options})


@pytest.fixture
def scene(tmp_path: Path, bench: Bench) -> Scene:
    return Scene(tmp_path, bench, audit_rate=0, idle_audits=True)


def lie(unit: Unit) -> Result:
    return outcome_with(b"lie about " + unit.key.encode())


def test_an_honest_run(scene: Scene) -> None:
    run = scene.submit(factoring())
    scene.finish(run, scene.join("alice", approved=True), scene.join("bob", approved=True))
    bundle = scene.export(run)
    for replay, verdict in ((0, "consistent"), ("auto", "proven"), ("all", "proven")):
        report = scene.verify(bundle, replay=replay, online=scene.client())
        assert (report.verdict, report.title, report.submitter) == (verdict, "A factor", scene.scientist.id)
    assert scene.verify(bundle, hub_key=None, replay=0).verdict == "unproven"
    assert scene.verify(bundle, hub_key=OTHER_HUB.id).verdict == "failed"


def test_a_lie_that_was_believed_for_a_while(scene: Scene) -> None:
    """Two trusted volunteers agree on a false result. The hub finds out only after somebody has published it."""
    run = scene.submit(chain(3))
    liars = [scene.join(name, streak=99) for name in ("liar", "accomplice")]
    honest = [scene.join(name, approved=True) for name in ("alice", "bob")]
    for people, behaviour in ((honest, None), (liars, lie), (honest, None)):  # one task after the other
        for who in people:
            scene.answer(who, scene.lease(who)[0], behaviour)
    assert scene.run_state(run) == "succeeded"
    published = scene.export(run)
    assert scene.verify(published, replay=0, online=scene.client()).verdict == "consistent"
    assert scene.verify(published).problems == ["re-executing task t1 gives a different result"]

    scene.referee()  # audits in its idle time
    assert scene.run_state(run) == "retracted"
    with pytest.raises(BundleError, match="is retracted; only succeeded runs can be exported"):
        scene.export(run)
    assert scene.verify(published, replay=0).verdict == "consistent", "the file knows nothing of that"
    report = scene.verify(published, replay=0, online=scene.client())
    assert report.problems == ["the hub has since retracted the result of task t1"]

    again = scene.submit(chain(3))
    scene.finish(again, *honest)
    report = scene.verify(scene.export(again), online=scene.client())
    assert (report.verdict, report.predating) == ("proven", 2), (
        "t0 and the corrected t1 were known, t2 was built on the lie"
    )


def test_a_dispute_settled_by_the_referee(scene: Scene) -> None:
    run = scene.submit(chain(1))
    scene.answer(scene.join("alice", approved=True), scene.lease(scene.people["alice"])[0])
    scene.answer(scene.join("mallory", approved=True), scene.lease(scene.people["mallory"])[0], lie)
    scene.finish(run)
    bundle = scene.export(run)
    assert scene.verify(bundle, replay=0).levels == {"t0": "hub_only"}, "one of two signatures is not a quorum"
    assert scene.verify(bundle).verdict == "proven"


def test_a_wrong_certificate_is_not_recorded(scene: Scene) -> None:
    run = scene.submit(factoring(91))
    mallory = scene.join("mallory", streak=99)
    scene.answer(mallory, scene.lease(mallory)[0], lambda _: outcome_with(u32(90)))
    scene.finish(run, scene.join("alice", approved=True), scene.join("bob", approved=True))
    assert scene.verify(scene.export(run), replay="all").verdict == "proven"
    assert scene.rows("SELECT verdict FROM votes WHERE worker = ?", mallory.id) == [("rejected",)]


# --- poison -------------------------------------------------------------------------------------------------

ODD_ROOT = "sha256:" + "0" * 64
POISON: dict[str, dict[str, object]] = {
    "for another hub": {"hub": OTHER_HUB.id},
    "in another name": {"worker": OTHER_HUB.id},
    "about another unit": {"unit": ODD_ROOT},
    "under another policy": {"policy": ODD_ROOT},
    "for another outcome": {"outcome": ODD_ROOT},
    "under a log that never was": {"log": LogView(size=1, root=ODD_ROOT)},
    "under an empty log that never was": {"log": LogView(size=0, root=ODD_ROOT)},
    "under a log of the future": {"log": LogView(size=2, root=ODD_ROOT)},
    "under a log of the far future": {"log": LogView(size=2**53 - 1, root=ODD_ROOT)},
}


def test_no_vote_can_spoil_the_record(scene: Scene) -> None:
    """Whatever a hub writes down must pass verification later, or one volunteer could discredit everybody's work."""
    run = scene.submit(chain(1))
    mallory = scene.join("mallory")
    grant = scene.lease(mallory)[0]
    outcome, outputs = scene.compute(grant.unit)
    for data in outputs:
        scene.hub.uploaded(mallory.id, grant.lease, scene.hub.blobs.put(data), len(data))
    for changes in POISON.values():
        with pytest.raises(HubError):
            scene.hub.vote(mallory.id, grant.lease, scene.ballot(mallory, grant, outcome, **changes))
    honest = scene.ballot(mallory, grant, outcome)
    misspelled = honest.vote.model_copy(update={"signature": sloppy(honest.vote.signature)})
    with pytest.raises(HubError):
        scene.hub.vote(mallory.id, grant.lease, honest.model_copy(update={"vote": misspelled}))
    # An old view is fine. She may have been offline.
    scene.hub.vote(mallory.id, grant.lease, scene.ballot(mallory, grant, outcome, log=EMPTY_VIEW))
    scene.finish(run, scene.join("alice", approved=True))
    bundle = scene.export(run)
    assert scene.verify(bundle, replay=0).levels == {"t0": "signed"}
    assert scene.verify(bundle).verdict == "proven"


@pytest.mark.parametrize("honest", [False, True])
def test_a_crowd_cannot_make_a_task_undecidable(scene: Scene, honest: bool) -> None:
    """Seventy accounts take turns at holding the task, let go of it, and later all come back with an answer."""
    run = scene.submit(chain(1))
    crowd = []
    for number in range(70):
        who = scene.join(f"sybil-{number}")
        crowd.append((who, scene.lease(who)[0]))
        scene.pass_time(61)
    for number, (who, grant) in enumerate(crowd):
        answer = scene.compute(grant.unit) if honest else outcome_with(b"answer %d" % number)
        scene.answer_with(who, grant, *answer)
    scene.finish(run)
    report = scene.verify(scene.export(run))
    assert (report.verdict, report.count("recomputed")) == ("proven", 1)


# --- the hub itself -------------------------------------------------------------------------------------------


def test_a_hub_that_lost_its_memory_is_noticed_by_everybody(scene: Scene, tmp_path: Path) -> None:
    """The operator restores a backup and removes the file that would have stopped the hub."""
    alice, bob = scene.join("alice", approved=True), scene.join("bob", approved=True)
    scene.hub.close()
    shutil.copy(scene.root / "hub.db", tmp_path / "backup.db")
    scene.hub = scene.open()
    run = scene.submit(chain(2))
    scene.finish(run, alice, bob)
    bundle = scene.export(run)
    witness = Witness(scene.client(), tmp_path / "state")
    witness.update()

    scene.hub.close()
    for file in (*scene.root.glob("hub.db*"), scene.root / "checkpoint"):
        file.unlink()
    shutil.copy(tmp_path / "backup.db", scene.root / "hub.db")
    scene.hub = scene.open()
    later = scene.submit(factoring())
    assert "does not contain the log in this bundle" in scene.verify(bundle, online=scene.client()).problems[0]
    with pytest.raises(LogTampered, match="and now signs one of 1, and it cannot prove that one continues the other"):
        witness.update()
    grant = scene.lease(alice)[0]
    outcome, outputs = scene.compute(grant.unit)
    for data in outputs:
        scene.hub.uploaded(alice.id, grant.lease, scene.hub.blobs.put(data), len(data))
    outcome = outcome.certified(["stdout"])
    with pytest.raises(HubError, match="a log this hub never had"):
        scene.hub.vote(alice.id, grant.lease, scene.ballot(alice, grant, outcome, log=witness.view))
    assert scene.run_state(later) == "running"


def test_old_checkpoints_still_match_their_lists(scene: Scene) -> None:
    """Somebody may ask for the retractions at the size of a checkpoint that is no longer the newest."""
    scene.submit(chain(1))
    for name in ("liar", "accomplice"):
        scene.answer(scene.join(name, streak=99), scene.lease(scene.people[name])[0], lie)
    client, statements = scene.client(), {}
    for _ in range(2):
        checkpoint = Checkpoint.verify(client.get("/v1/log/checkpoint"), scene.hub.id)
        statements[checkpoint.size] = checkpoint.retracted
        scene.referee()
    assert statements.keys() == {2, 4}, "submission and receipt, then retraction and corrected receipt"
    for size, commitment in statements.items():
        listed = client.get_json(f"/v1/log/retracted/{size}")["retracted"]
        assert (listed, retracted_digest(listed)) == ([1] if size == 4 else [], commitment)


def test_results_are_used_again_only_if_they_would_have_been_the_same(scene: Scene) -> None:
    people = [scene.join(name, approved=True) for name in ("alice", "bob")]

    def graph(**limits: int) -> Graph:
        graph = Graph("limits")
        kernel = graph.kernel("k", TRACE)
        graph.task("t", kernel, limits=SMALL.model_copy(update=limits), verify=quorum(2))
        return graph

    first = scene.submit(graph())
    scene.finish(first, *people)
    votes = scene.one("SELECT count(*) FROM votes")
    for limits, is_known in (({"fuel": 10**9}, True), ({"output_bytes": 7}, False), ({"memory_bytes": 2**22}, False)):
        run = scene.submit(graph(**limits))
        assert (scene.run_state(run) == "succeeded") == is_known
        scene.finish(run, *people)
        report = scene.verify(scene.export(run), replay="all")
        assert (report.verdict, report.predating) == ("proven", int(is_known)), limits
    # With another output limit it is still the same work, whose answer everybody can read. The hub did that by itself.
    assert scene.one("SELECT count(*) FROM votes") == 2 * int(str(votes))
