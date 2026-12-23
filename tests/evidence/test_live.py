"""The whole way once, with nothing simulated: hub, volunteers, sandboxes, network, export and verification."""

from __future__ import annotations

import threading
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from csci import Graph
from csci.blobs import BlobStore
from csci.bundle import export_bundle
from csci.checkpoint import Checkpoint
from csci.client import HubClient, HubUnreachable, KnownHubs
from csci.evidence import Submission
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.server import background_hub
from csci.identity import Identity
from csci.local import execute_unit
from csci.protocol import SubmitRequest
from csci.verify import verify_bundle
from csci.worker.agent import Agent, Options
from csci.worker.witness import LogTampered
from tests.evidence.conftest import Bench
from tests.evidence.forge import SCIENTIST, Parts, factoring


def volunteer(url: str, home: Path, **options: Any) -> Agent:
    who = Identity.generate()
    client = HubClient(url, KnownHubs(home / "known"), who)
    wishes = Options(name=home.name, until_idle=True, memory_bytes=2**30, **options)
    return Agent(client, who, wishes, cache=home / "cache", state=home / "state")


def submit(client: HubClient, graph: Graph) -> str:
    for data in graph.blobs.values():
        client.upload("/v1/blobs", data)
    submission = Submission(hub=client.hub, manifest=graph.manifest().digest)
    signature = SCIENTIST.sign_object("submission", submission.to_wire())
    run: str = client.post("/v1/runs", SubmitRequest(manifest=graph.manifest(), signature=signature))["run"]
    return run


def test_from_submission_to_proof(bench: Bench, tmp_path: Path) -> None:
    Hub.create(tmp_path / "hub", "Live")
    with background_hub(tmp_path / "hub", HubConfig(min_free_bytes=0)) as (hub, url):
        hub.authorize(SCIENTIST.id, "tests")
        client = HubClient(url, KnownHubs(tmp_path / "known"), SCIENTIST)
        with closing(client):
            run = submit(client, factoring(91))
            agents = [volunteer(url, tmp_path / name) for name in ("alice", "bob")]
            threads = [threading.Thread(target=agent.run) for agent in agents]
            for thread in threads:
                thread.start()
            while any(thread.is_alive() for thread in threads):
                threads[0].join(0.2)
                for agent in agents:
                    agent._wake.set()  # somebody who cannot wait to ask again
            assert client.get_json(f"/v1/runs/{run}")["state"] == "succeeded"

            export_bundle(client, run, tmp_path / "run.zip", BlobStore(tmp_path / "scratch"))
            bundle, bench.execute = Parts.read(tmp_path / "run.zip"), execute_unit
            report = bench.verify(bundle, hub_key=hub.id, replay="all", online=client)
            assert (report.verdict, report.levels) == ("proven", {"factor": "recomputed", "report": "recomputed"})
            assert bundle.blobs[report.results[-1].digest] == b"kernel\0" + (7).to_bytes(4, "little")

        for name in ("alice", "bob"):
            (remembered,) = (tmp_path / name / "state").iterdir()
            assert Checkpoint.verify(remembered.read_bytes(), hub.id).origin == hub.id, "every volunteer is a witness"

    assert verify_bundle(tmp_path / "run.zip", hub_key=hub.id, replay=0).verdict == "consistent", (
        "the hub is not needed"
    )
    with pytest.raises(HubUnreachable):
        verify_bundle(tmp_path / "run.zip", online=HubClient(url, KnownHubs(tmp_path / "known")))


def test_a_harness_leaves_a_hub_that_forgot_its_history(tmp_path: Path) -> None:
    root = tmp_path / "hub"
    Hub.create(root, "Forgetful")
    for graph, notices in ((factoring(91), False), (factoring(77), True)):
        with background_hub(root, HubConfig(min_free_bytes=0)) as (hub, url):
            hub.authorize(SCIENTIST.id, "tests")
            submit(HubClient(url, KnownHubs(tmp_path / f"known-{notices}"), SCIENTIST), graph)
            (tmp_path / "alice" / "known").unlink(missing_ok=True)  # the hub has another port every time
            alice = volunteer(url, tmp_path / "alice", max_tasks=0)
            if notices:
                with pytest.raises(LogTampered, match="lost or rewritten part of its history"):
                    alice.run()
            else:
                alice.run()
        for file in (*root.glob("hub.db*"), root / "checkpoint"):
            file.unlink()
