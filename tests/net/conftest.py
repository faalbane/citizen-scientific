from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.hub.world import World
from tests.net.support import FakeHub, Wire, at_work


@pytest.fixture(autouse=True)
def _nobody_stays_at_work() -> Iterator[None]:
    yield
    while at_work:
        at_work.pop().abandon()


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    world = World(tmp_path / "hub", audit_rate=0)
    yield world
    world.hub.close()


@pytest.fixture
def wire(world: World) -> Iterator[Wire]:
    wire = Wire(world)
    yield wire
    wire.close()


@pytest.fixture
def fake() -> FakeHub:
    return FakeHub()


@pytest.fixture
def hurry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shrink every pause of the harness to a five-hundredth. They are all multiplied with a random factor."""
    monkeypatch.setattr("csci.worker.agent.random.uniform", lambda *_: 0.002)
