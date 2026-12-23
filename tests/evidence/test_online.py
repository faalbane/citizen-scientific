"""Asking the hub, which may have changed its mind, its history or its operator since the bundle was made."""

from __future__ import annotations

import pytest

from csci.checkpoint import retracted_digest
from csci.client import HubKeyChanged, HubRefused, HubUnreachable
from csci.verify import verify_bundle
from tests.evidence.conftest import Bench
from tests.evidence.forge import OTHER_HUB, Forge, Parts, Served, chain, factoring


@pytest.fixture
def forge() -> Forge:
    return Forge()


@pytest.fixture
def parts(forge: Forge) -> Parts:
    return forge.run(chain(3))


def test_nothing_new(bench: Bench, forge: Forge, parts: Parts) -> None:
    report = bench.verify(parts, online=Served(forge))
    assert (report.verdict, report.online, report.log_size) == ("proven", True, 4)
    forge.run(factoring())
    assert bench.verify(parts, online=Served(forge)).log_size == 7


def test_a_later_retraction(bench: Bench, forge: Forge, parts: Parts) -> None:
    forge.retract(2)
    assert bench.verify(parts).verdict == "proven", "the bundle itself cannot know"
    report = bench.verify(parts, online=Served(forge))
    assert (report.verdict, report.problems) == ("failed", ["the hub has since retracted the result of task t1"])
    assert not bench.attempts, "and there is no need to compute anything to find that out"


@pytest.mark.parametrize(
    "answer",
    [
        {"retracted": []},
        {"retracted": [2, 3]},
        {"retracted": ["2"]},
        {"retracted": [True]},
        {"retracted": [[2]]},
        {"retracted": {"2": 2}},
        {"retracted": 2},
        {"retracted": None},
        {},
        [],
        b"\xff",
        b"[2.0]",
    ],
)
def test_a_retraction_that_is_not_admitted(bench: Bench, forge: Forge, parts: Parts, answer: object) -> None:
    forge.retract(2)
    report = bench.verify(parts, online=Served(forge, {"/v1/log/retracted": answer}))
    assert report.problems == ["the hub's list of retractions does not match its signed checkpoint"]


def test_a_retraction_that_was_never_on_the_list(bench: Bench, forge: Forge, parts: Parts) -> None:
    """Signed, but false. Its log contains the retraction, for whoever reads all of it."""
    forge.retract(2)
    note = forge.checkpoint(retracted=retracted_digest([])).encode()
    hub = Served(forge, {"/v1/log/checkpoint": note, "/v1/log/retracted": {"retracted": []}})
    assert bench.verify(parts, online=hub).verdict == "proven", "only thanks to recomputing it"


def test_a_log_without_the_part_in_the_bundle(bench: Bench, forge: Forge, parts: Parts) -> None:
    complaint = ["the hub's current log does not contain the log in this bundle"]
    rewritten = Forge()
    rewritten.run(chain(3), voters=())
    assert bench.verify(parts, online=Served(rewritten)).problems == complaint
    rewritten.run(factoring())
    assert bench.verify(parts, online=Served(rewritten)).problems == complaint
    for size in (0, 2):
        shorter = Served(forge, {"/v1/log/checkpoint": forge.checkpoint(size).encode()})
        assert bench.verify(parts, online=shorter).problems == complaint
    forge.run(factoring())
    for proof in ({"proof": []}, {"proof": ["AAAA"]}, {"proof": ["*"]}, {"proof": [1]}, {"proof": 1}, {}, [], b"{"):
        evasive = Served(forge, {"/v1/log/consistency": proof})
        assert bench.verify(parts, online=evasive).problems == complaint
    assert (
        bench.verify(parts, online=Served(forge, {"/v1/log/consistency": HubRefused(400, "no")})).problems == complaint
    )


def test_another_hub(bench: Bench, parts: Parts) -> None:
    report = bench.verify(parts, online=Served(Forge(OTHER_HUB)))
    assert report.problems == ["https://hub.example is a different hub than the one in the bundle"]


@pytest.mark.parametrize(
    "answers",
    [
        {"/v1/log/checkpoint": HubUnreachable("no connection")},
        {"/v1/log/checkpoint": HubKeyChanged("an impostor")},
        {"/v1/log/checkpoint": HubRefused(500, "internal error")},
        {"/v1/log/checkpoint": b"nonsense"},
        {"/v1/log/checkpoint": Forge().checkpoint(origin=OTHER_HUB.id).encode()},
        {"/v1/log/consistency": HubRefused(500, "internal error")},
        {"/v1/log/consistency": HubRefused(507, "the hub is low on disk space")},
        {"/v1/log/retracted": HubUnreachable("no connection")},
    ],
)
def test_no_answer_is_no_verdict(bench: Bench, forge: Forge, parts: Parts, answers: dict[str, object]) -> None:
    """Whoever asks wants to know. The answer must not get lost between good news, nor cost hours of computing first."""
    forge.run(factoring())
    with pytest.raises((HubUnreachable, HubRefused, HubKeyChanged)):
        verify_bundle(parts.write(bench.directory / "bundle.zip"), online=Served(forge, answers))
    assert not bench.attempts
