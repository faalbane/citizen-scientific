"""A volunteer's harness, facing hubs that lie, networks that fail and owners who change their mind.

The sandbox is replaced by a function here, so that a test decides how long a task takes and how it ends. Everything else is
the real harness, with its threads.
"""

from __future__ import annotations

import errno
import random
import threading
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from csci.canonical import digest_bytes
from csci.client import HubRefused
from csci.evidence import Vote
from csci.identity import Identity
from csci.model import CertificatePolicy, Checker, Limits, Outcome, Unit, policy_digest
from csci.protocol import LeaseGrant
from csci.runtime.errors import HostError
from csci.runtime.sandbox import SandboxResult, memory_needed
from csci.worker import agent as agent_module
from csci.worker.agent import MIB, Agent, Event, _Task
from csci.worker.witness import LogTampered
from tests.hub.world import World, outcome_with, simple_graph
from tests.net.support import (
    FakeHub,
    Network,
    Volunteer,
    Wire,
    endless,
    eventually,
    grant,
    honest,
    name_of,
    response,
    result_of,
)

pytestmark = pytest.mark.usefixtures("hurry", "_every_byte_counts")

GONE = (410, {"error": "this task is already accepted"})
Compute = Callable[[_Task], SandboxResult]


@pytest.fixture
def _every_byte_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Files on a disk take whole blocks. That is tested elsewhere."""
    monkeypatch.setattr("csci.blobs.BLOCK_BYTES", 1)


@pytest.fixture
def me() -> Identity:
    return Identity.generate()


@pytest.fixture
def volunteer(fake: FakeHub, me: Identity, tmp_path: Path) -> Callable[..., Volunteer]:
    def make(compute: Compute = lambda task: honest(task.grant.unit), *faults: Any, **options: Any) -> Volunteer:
        return Volunteer(Network(fake, list(faults)).client(tmp_path, me), me, tmp_path, compute, **options)

    return make


def until(done: threading.Event) -> Compute:
    """Something that computes until ``done``, and can be cancelled like the sandbox."""

    def compute(task: _Task) -> SandboxResult:
        while not done.is_set():
            if task.cancel.wait(0.002):
                raise HostError("cancelled", "stopped after 0 s")
        return honest(task.grant.unit)

    return compute


def releases(fake: FakeHub) -> list[tuple[str, str]]:
    return [(heard.message["reason"], heard.message["detail"]) for heard in fake.named("release")]


def votes(fake: FakeHub) -> list[Vote]:
    return [Vote.from_wire(heard.message["vote"]) for heard in fake.named("result")]


# --- what this computer puts up with --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("offer", "why"),
    [
        (grant(limits=Limits(memory_bytes=2048 * MIB)), "needs more memory than allowed here"),
        (grant(limits=Limits(output_bytes=1000 * MIB)), "needs more memory than allowed here"),
        (grant(runtime="csci-wasi-2+wasmtime-99"), "needs runtime csci-wasi-2+wasmtime-99"),
        (grant(files={"in/big": digest_bytes(b"x" * 5000)}), "its files are larger than allowed here"),
        (
            grant(files={f"in/{n}": digest_bytes(bytes([n]) * 900) for n in range(5)}),
            "its files are larger than allowed here",
        ),
        (grant(kernel=digest_bytes(b"k" * 3000)), "its files are larger than allowed here"),
    ],
    ids=["memory", "outputs", "runtime", "one input", "many inputs", "kernel"],
)
def test_the_hub_does_not_decide_what_this_computer_does(
    fake: FakeHub,
    volunteer: Callable[..., Volunteer],
    monkeypatch: pytest.MonkeyPatch,
    offer: LeaseGrant,
    why: str,
) -> None:
    monkeypatch.setattr(agent_module, "MAX_KERNEL_BYTES", 2000)
    for data in (b"x" * 5000, b"k" * 3000, *(bytes([n]) * 900 for n in range(5))):
        fake.blobs[digest_bytes(data)] = data
    fake.replies["leases"] = [fake.offer(offer)]
    computed: list[_Task] = []
    harness = volunteer(computed.append, max_input_bytes=4000, memory_bytes=2048 * MIB).start().finish()
    assert (computed, fake.named("blobs")) == ([], []), "it knows before it has downloaded anything"
    assert releases(fake) == [("declined", why)]
    assert (harness.finished, harness.kinds()) == (0, ["started", "failed"])


def test_inputs_need_memory_too(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    data = b"x" * (2 * MIB)
    fake.blobs[digest_bytes(data)] = data
    unit = {"files": {"in/data": digest_bytes(data)}, "limits": Limits(memory_bytes=MIB, output_bytes=0)}
    enough = memory_needed(Limits(memory_bytes=MIB, output_bytes=0), len(b"kernel"), 2 * MIB)
    for number, memory in enumerate((enough - 1, enough)):
        fake.replies["leases"] = [fake.offer(grant(number, **unit))]
        assert volunteer(memory_bytes=memory).start().finish().finished == number
    assert releases(fake) == [("declined", "needs more memory than allowed here")]


def test_the_memory_limit_holds_for_all_tasks_together(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """The hub was asked for tasks that fit side by side. This one hands out larger ones; they have to take turns."""
    running, most, lock, pair = 0, 0, threading.Lock(), threading.Barrier(2)

    def compute(task: _Task) -> SandboxResult:
        nonlocal running, most
        with lock:
            running += 1
            most = max(most, running)
        pair.wait(20)  # two of them do fit
        time.sleep(0.02)
        with lock:
            running -= 1
        return honest(task.grant.unit)

    large = Limits(memory_bytes=700 * MIB, output_bytes=0)
    fake.replies["leases"] = [fake.offer(*(grant(number, limits=large) for number in range(4)))]
    harness = volunteer(compute, slots=4, memory_bytes=2048 * MIB).start().finish()
    assert (harness.finished, most) == (4, 2)


def test_results_that_wait_for_the_network_take_memory_too(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """With a hub that did not answer, 1.8 GiB of them lay around on a computer that had allowed 1.3 for everything."""
    begun: list[_Task] = []

    def compute(task: _Task) -> SandboxResult:
        begun.append(task)
        data = b"x" * MIB
        outputs = {"stdout": digest_bytes(data), "stderr": digest_bytes(b"")}
        return result_of(Outcome(status="ok", reason="exit", exit_code=0, fuel=1, outputs=outputs), data)

    limits = Limits(memory_bytes=MIB, output_bytes=MIB)
    enough_for_one = memory_needed(limits, len(b"kernel")) + MIB - 1
    fake.replies["leases"] = [fake.offer(grant(0, limits=limits), grant(1, limits=limits))]
    gate = Gate("outputs")
    harness = volunteer(compute, gate, slots=2, memory_bytes=enough_for_one).start()
    assert gate.reached.wait(10)
    time.sleep(0.2)
    assert (len(begun), harness._memory_used) == (1, MIB), "its sandbox has ended, but the result is still here"
    gate.open.set()
    assert (harness.finish().finished, len(begun), harness._memory_used) == (2, 2, 0)


def test_a_large_task_gets_its_turn(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """It needs nearly all the memory. As long as small ones came in, there was never enough at one moment."""
    order: list[str] = []
    first_done = threading.Event()

    def compute(task: _Task) -> SandboxResult:
        order.append(task.grant.unit.args[0])
        if task.grant.unit.args[0] == "0":
            first_done.wait(20)
        return honest(task.grant.unit)

    small, large = Limits(memory_bytes=MIB, output_bytes=0), Limits(memory_bytes=200 * MIB, output_bytes=0)
    kinds = [(0, small), (1, large), *((number, small) for number in range(2, 8))]
    offers = [grant(number, limits=limits, args=[str(number)]) for number, limits in kinds]
    memory = memory_needed(large, len(b"kernel")) + 100 * MIB
    harness = volunteer(compute, slots=8, memory_bytes=memory)

    def the_large_one(_: object) -> object:
        eventually(lambda: order, "the first one to start")
        return fake.offer(offers[1])

    def the_small_ones(_: object) -> object:
        eventually(lambda: harness._waiting_for_memory, "the large one to stand in line")
        return fake.offer(*offers[2:])

    fake.replies["leases"] = [fake.offer(offers[0]), the_large_one, the_small_ones]
    harness.start()
    eventually(lambda: len(harness._tasks) == 8)
    time.sleep(0.2)
    assert order == ["0"], "the others fit next to it, but the large one was here before them"
    first_done.set()
    assert harness.finish().finished == 8
    assert order[1] == "1"


def test_it_asks_for_what_fits_next_to_each_other_with_everything_that_takes_memory(
    fake: FakeHub, volunteer: Callable[..., Volunteer]
) -> None:
    volunteer(slots=4, memory_bytes=2000 * MIB).start().finish()
    asked = [(heard.message["slots"], heard.message["memory_bytes"]) for heard in fake.named("leases")]
    assert asked[:2] == [(4, 500 * MIB), (1, 2000 * MIB)]


def test_it_reckons_with_what_its_tasks_really_need(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """With the size of the kernel and the inputs, which it knows by then. Otherwise it gets more than fits side by side."""
    data, done = b"x" * 40 * MIB, threading.Event()
    fake.blobs[digest_bytes(data)] = data
    limits = Limits(memory_bytes=MIB, output_bytes=0)
    fake.replies["leases"] = [fake.offer(grant(files={"in/x": digest_bytes(data)}, limits=limits))]
    harness = volunteer(until(done), slots=2, memory_bytes=1000 * MIB)
    fake.usual["leases"] = lambda _: {"leases": [], "retry_after": 0, "waiting": {}, "drained": bool(harness.finished)}
    harness.start()
    left = 1000 * MIB - memory_needed(limits, len(b"kernel"), len(data))
    eventually(lambda: left in [heard.message["memory_bytes"] for heard in fake.named("leases")])
    done.set()
    harness.finish()


# --- what it signs --------------------------------------------------------------------------------------


def test_it_signs_what_it_computed_and_nothing_it_was_told(
    fake: FakeHub, volunteer: Callable[..., Volunteer], me: Identity
) -> None:
    offer = grant(files={"in/x": digest_bytes(b"kernel")})
    fake.replies["leases"] = [fake.offer(offer)]
    fake.usual["outputs"] = {"digest": "sha256:" + "0" * 64, "outcome": "sha256:" + "1" * 64}  # nobody listens to this
    volunteer().start().finish()
    (vote,) = votes(fake)
    outcome = honest(offer.unit).execution.outcome
    attestation = vote.attestation
    assert vote.is_valid()
    assert (attestation.hub, attestation.worker) == (fake.key.id, me.id)
    assert (attestation.unit, attestation.policy) == (offer.unit.key, policy_digest(offer.policy))
    assert attestation.outcome == outcome.digest
    assert fake.named("result")[0].message["outcome"] == outcome.to_wire()


@pytest.mark.parametrize(
    "extra", [{"unit_key": "sha256:" + "0" * 64}, {"outcome": "sha256:" + "0" * 64}, {"lease": "../../runs/x"}]
)
def test_a_task_with_something_to_repeat_is_not_accepted(
    fake: FakeHub, volunteer: Callable[..., Volunteer], extra: dict[str, str]
) -> None:
    reply = fake.offer(grant())
    reply["leases"][0] |= extra
    fake.replies["leases"] = [reply]
    computed: list[_Task] = []
    harness = volunteer(computed.append).start().finish()
    assert (computed, fake.named("result"), harness.kinds()) == ([], [], ["offline", "online"])


CHECKED = CertificatePolicy(checker=Checker(kernel=digest_bytes(b"kernel")), outputs=["out/fold"])


@pytest.mark.parametrize("found", [True, False])
def test_only_what_the_checker_examines_is_reported(
    fake: FakeHub, volunteer: Callable[..., Volunteer], found: bool
) -> None:
    outcome, outputs = outcome_with(b"the fold", name="out/fold" if found else "out/other", fuel=12345)
    fake.replies["leases"] = [fake.offer(grant(policy=CHECKED))]
    volunteer(lambda _: result_of(outcome, *outputs)).start().finish()
    reported = Outcome.from_wire(fake.named("result")[0].message["outcome"])
    uploaded = [heard.path.rsplit("/", 1)[1] for heard in fake.named("outputs")]
    if found:
        assert (reported.status, reported.outputs) == ("ok", {"out/fold": digest_bytes(b"the fold")})
        assert uploaded == [digest_bytes(b"the fold")]
    else:
        assert (reported.status, reported.reason) == ("failed", "missing_output")
        assert uploaded == []
    assert reported.fuel == 0


# --- hubs that hand out nonsense ------------------------------------------------------------------------


def twice(offer: LeaseGrant) -> list[LeaseGrant]:
    return [offer, offer]


def another_task_under_the_same_lease(offer: LeaseGrant) -> list[LeaseGrant]:
    return [offer, grant(99, lease=offer.lease)]


def more_than_asked_for(offer: LeaseGrant) -> list[LeaseGrant]:
    return [offer, grant(98), grant(99)]


@pytest.mark.parametrize("lie", [twice, another_task_under_the_same_lease, more_than_asked_for])
def test_a_hub_that_hands_out_other_tasks_than_were_asked_for(
    fake: FakeHub, volunteer: Callable[..., Volunteer], lie: Callable[[LeaseGrant], list[LeaseGrant]]
) -> None:
    fake.replies["leases"] = [fake.offer(*lie(grant(1))), fake.offer(grant(2))]
    computed = []

    def compute(task: _Task) -> SandboxResult:
        computed.append(task.grant)
        return honest(task.grant.unit)

    harness = volunteer(compute, slots=2, memory_bytes=4096 * MIB).start().finish()
    assert computed == [grant(2)], "none of the first lot, and work goes on"
    assert harness.events[0] == Event("offline", detail="the hub handed out more than it was asked for")


def test_a_lease_that_is_already_running_is_not_taken_again(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    done = threading.Event()
    fake.replies["leases"] = [fake.offer(grant(1)), fake.offer(grant(1)), fake.offer(grant(2))]
    harness = volunteer(until(done), slots=3, memory_bytes=8192 * MIB).start()
    eventually(lambda: len(harness._tasks) == 2)
    done.set()
    assert harness.finish().finished == 2


GARBAGE: dict[str, Any] = {
    "nothing": {},
    "a list": [],
    "no list of leases": {"leases": None, "retry_after": 1, "waiting": {}, "drained": False},
    "a negative pause": {"leases": [], "retry_after": -5, "waiting": {}, "drained": False},
    "text for a pause": {"leases": [], "retry_after": "5", "waiting": {}, "drained": False},
    "an empty lease": {"leases": [{}], "retry_after": 1, "waiting": {}, "drained": False},
    "escape sequences": {"leases": [], "retry_after": 1, "waiting": {"\x1b[2J": 1}, "drained": False},
    "not JSON": b"\xff",
}


@pytest.mark.parametrize("reply", GARBAGE.values(), ids=GARBAGE.keys())
def test_garbage_is_not_the_end(fake: FakeHub, volunteer: Callable[..., Volunteer], reply: Any) -> None:
    fake.replies["leases"] = [reply, reply, fake.offer(grant())]
    harness = volunteer().start().finish()
    assert (harness.finished, harness.kinds()) == (1, ["offline", "online", "started", "counted"])
    assert all(event.detail.isprintable() for event in harness.events)


def test_a_hub_that_asks_for_absurd_patience(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """Python's timeouts overflow at 292 years. A thread that dies of that would take the harness, or its leases, with it."""
    fake.usual["hub"] = lambda _: fake.info(heartbeat_seconds=2**53 - 1)
    waiting = {"leases": [], "retry_after": 2**53 - 1, "waiting": {"a reason": 1}, "drained": False}
    fake.replies["leases"] = [waiting]
    harness = volunteer().start()
    eventually(lambda: harness.events)
    harness.drain()
    harness.finish()
    assert harness.events == [Event("waiting", detail="1 a reason")]
    assert harness._heartbeat_seconds == agent_module.LONGEST_WAIT


@pytest.mark.parametrize(
    "tasks",
    [
        pytest.param(lambda n: grant(n, runtime="another"), id="tasks it cannot take"),
        pytest.param(lambda n: grant(n, kernel=digest_bytes(b"gone")), id="files that do not exist"),
        pytest.param(grant, id="results it then refuses"),
    ],
)
def test_a_hub_with_nothing_but_trouble_gets_less_and_less_attention(
    fake: FakeHub,
    volunteer: Callable[..., Volunteer],
    monkeypatch: pytest.MonkeyPatch,
    tasks: Callable[[int], LeaseGrant],
) -> None:
    monkeypatch.setattr(agent_module, "DOWNLOAD_SECONDS", 0)
    asked: list[float] = []

    def another(request: httpx.Request) -> httpx.Response:
        asked.append(time.monotonic())
        return fake.sign(request, fake.offer(tasks(len(asked))))

    fake.usual["leases"] = another
    fake.usual["result"] = (400, {"error": "I do not like it"})
    harness = volunteer().start()
    eventually(lambda: len(asked) >= 8)
    harness.abandon()
    harness.finish()
    assert asked[7] - asked[0] > 0.25, "2 + 4 + 8 + ... + 128 ms, a five-hundredth of the real pauses"
    assert harness.finished == 0


# --- who may stop a task --------------------------------------------------------------------------------

LOGIN = b"<html><h1>Please sign in to this network</h1></html>"


def test_only_the_hub_itself_can_stop_a_task(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """One task for every possible answer to a heartbeat, all at the same time."""

    def dead(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("network is unreachable")

    stranger = FakeHub()
    stranger.key = Identity.generate()
    harmless: list[Any] = [
        response(410, LOGIN),
        response(410, b'{"error":"this task is already accepted"}'),
        response(404, LOGIN),
        response(200, LOGIN),
        response(502, b""),
        lambda request: stranger.sign(request, GONE),
        dead,
        (500, {"error": "internal error"}),
        (429, {"error": "too many requests"}),
        (401, {"error": "the timestamp is off"}),
        (409, {"error": "conflict"}),
        b"not JSON",
        {},
    ]
    final: list[Any] = [GONE, (404, {"error": "no such lease"}), (403, {"error": "this volunteer is suspended"})]
    answers = harmless + final

    def heartbeat(request: httpx.Request) -> httpx.Response:
        reply = answers[int(request.url.path.split("/")[3], 16)]
        reply = reply(request) if callable(reply) else reply
        return reply if isinstance(reply, httpx.Response) else fake.sign(request, reply)

    fake.usual["heartbeat"] = heartbeat
    small = Limits(memory_bytes=65536, output_bytes=0)
    fake.replies["leases"] = [fake.offer(*(grant(number, limits=small) for number in range(len(answers))))]
    done = threading.Event()
    harness = volunteer(until(done), slots=len(answers), memory_bytes=32 * 1024 * MIB).start()
    eventually(lambda: len({heard.path for heard in fake.named("heartbeat")}) == len(answers), "a heartbeat for each")
    eventually(lambda: len(harness._tasks) == len(harmless), "the tasks that were called off to stop")
    done.set()
    assert harness.finish().finished == len(harmless)
    reasons = sorted(event.detail for event in harness.events if event.kind == "dropped")
    assert reasons == ["no such lease", "this task is already accepted", "this volunteer is suspended"]
    assert releases(fake) == [], "there is nothing to give back"


def test_a_heart_that_stops_is_noticed(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    """If only the heartbeats ended, the harness would go on computing while every lease expires."""

    def bug(*_: object) -> None:
        raise ZeroDivisionError("a bug")

    monkeypatch.setattr(Agent, "_beat", bug)
    fake.replies["leases"] = [fake.offer(grant())]
    with pytest.raises(ZeroDivisionError):
        volunteer(until(threading.Event())).start().finish()
    assert releases(fake) == [("shutdown", "")]


def test_a_bug_in_one_task_stops_everything_and_says_so(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    def compute(task: _Task) -> SandboxResult:
        if task.grant.unit.args == ["1"]:
            raise ZeroDivisionError("a bug")
        return until(threading.Event())(task)

    fake.replies["leases"] = [fake.offer(grant(0)), fake.offer(grant(1))]
    with pytest.raises(ZeroDivisionError):
        volunteer(compute, slots=2, memory_bytes=4096 * MIB).start().finish()
    assert releases(fake) == [("shutdown", "")], "the other task goes back"


def test_a_suspended_volunteer_hears_why(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    fake.replies["leases"] = [fake.offer(grant()), (403, {"error": "this volunteer is suspended: faulty memory"})]
    with pytest.raises(HubRefused, match="faulty memory"):
        volunteer(until(threading.Event()), slots=2, memory_bytes=4096 * MIB).start().finish()
    assert releases(fake) == [("shutdown", "")]


def test_a_hub_with_another_runtime_is_left_alone(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    fake.usual["hub"] = lambda _: fake.info(runtime="csci-wasi-9", version="9.9")
    with pytest.raises(HubRefused, match=r"this hub needs csci 9\.9 \(runtime csci-wasi-9\)"):
        volunteer().start().finish()
    assert {heard.path for heard in fake.heard} == {"/v1/hub"}


# --- getting things there and back ----------------------------------------------------------------------


class Weather:
    """Loses requests, or their answers, or says something of its own instead."""

    def __init__(self, network: Callable[[httpx.Request], httpx.Response], name: str) -> None:
        self.network, self.name, self.forecast = network, name, list[Any]()

    def __call__(self, request: httpx.Request) -> httpx.Response | None:
        if name_of(request.url.path) != self.name or not self.forecast:
            return None
        trouble = self.forecast.pop(0)
        if trouble == "lost on the way back":
            self.network(request)
        if isinstance(trouble, str):
            raise httpx.ReadTimeout(trouble)
        return trouble  # type: ignore[no-any-return]


@pytest.mark.parametrize("step", ["blobs", "outputs", "checkpoint", "result"])
def test_a_result_survives_the_network_and_arrives_once(
    wire: Wire, tmp_path: Path, step: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = wire.world
    alice = world.join("alice")
    world.submit(simple_graph(3))
    monkeypatch.setattr(agent_module, "WITNESS_SECONDS", -1)
    weather = Weather(wire, step)

    def ask_for_work(request: httpx.Request) -> None:
        if name_of(request.url.path) == "leases" and not weather.forecast and not wire.world.one("SELECT 1 FROM votes"):
            weather.forecast += ["lost on the way there", "lost on the way back"]
            weather.forecast += [response(502, LOGIN), response(410, LOGIN)]

    client = Network(wire, [ask_for_work, weather]).client(tmp_path, alice, clock=world.clock)
    harness = Volunteer(client, alice, tmp_path, max_tasks=3).start().finish()
    assert weather.forecast == []
    assert (harness.finished, harness.kinds().count("counted")) == (3, 3)
    assert world.one("SELECT count(*) FROM votes WHERE verdict != 'rejected'") == 3
    assert world.one("SELECT count(*) FROM leases WHERE state = 'voted'") == 3


@pytest.mark.parametrize("status", [401, 408, 429, 500, 503, 507])
@pytest.mark.parametrize("step", ["outputs", "checkpoint", "result"])
def test_a_hub_in_trouble_does_not_cost_a_finished_result(
    fake: FakeHub, volunteer: Callable[..., Volunteer], step: str, status: int
) -> None:
    fake.replies["leases"] = [fake.offer(grant())]
    normal = fake.usual.get(step, {})
    fake.replies[step] = [(status, {"error": "not now"})] * 4 if step != "checkpoint" else [normal]
    if step == "checkpoint":
        fake.usual["checkpoint"] = (status, {"error": "not now"})
    harness = volunteer().start().finish()
    assert harness.finished == 1
    assert releases(fake) == []


@pytest.mark.parametrize("status", [429, 500, 507])
def test_a_hub_that_is_out_of_space_stops_nothing(
    fake: FakeHub, volunteer: Callable[..., Volunteer], status: int
) -> None:
    """It hands out no work for a while. What is already running goes on."""
    done = threading.Event()
    full = (status, {"error": "the hub is low on disk space"})
    fake.replies["leases"] = [fake.offer(grant(0)), full, full, fake.offer(grant(1))]
    harness = volunteer(until(done), slots=2, memory_bytes=4096 * MIB).start()
    eventually(lambda: len(harness._tasks) == 2, "work after the trouble")
    done.set()
    assert harness.finish().finished == 2
    assert harness.events[1:3] == [
        Event("offline", detail="the hub says: the hub is low on disk space"),
        Event("online"),
    ]


@pytest.mark.parametrize("step", ["outputs", "result"])
@pytest.mark.parametrize("status", [403, 404, 410])
def test_a_result_nobody_wants_any_more(
    fake: FakeHub, volunteer: Callable[..., Volunteer], step: str, status: int
) -> None:
    fake.replies["leases"] = [fake.offer(grant())]
    fake.usual[step] = (status, {"error": "too late"})
    harness = volunteer().start().finish()
    assert (harness.finished, harness.kinds()) == (0, ["started", "dropped"])
    assert (len(fake.named(step)), releases(fake)) == (1, [])


@pytest.mark.parametrize("arrived", [True, False])
def test_a_result_that_arrived_although_the_answer_got_lost(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch, arrived: bool
) -> None:
    """The next heartbeat hears that nothing more is wanted. That can mean two things, so it is worth asking once more."""
    monkeypatch.setattr(
        "csci.worker.agent.random.uniform", lambda *_: 10.0
    )  # the heartbeat comes before the next attempt
    fake.replies["leases"] = [fake.offer(grant())]
    fake.replies["result"] = [httpx.ReadTimeout("lost on the way back"), {} if arrived else GONE]
    fake.usual["heartbeat"] = (410, {"error": "this lease is voted" if arrived else "this task is already accepted"})
    harness = volunteer(max_tasks=1).start().finish()
    assert (harness.finished, len(fake.named("result"))) == (int(arrived), 2)
    assert harness.kinds()[-1] == ("counted" if arrived else "dropped")


@pytest.mark.parametrize("status", [400, 409, 413])
def test_a_result_the_hub_does_not_accept_is_not_computed_again(
    fake: FakeHub, volunteer: Callable[..., Volunteer], status: int
) -> None:
    """Without a word, the hub would soon hand the same task to the same computer, which would get the same result."""
    fake.replies["leases"] = [fake.offer(grant())]
    fake.usual["result"] = (status, {"error": "the outputs are too large"})
    harness = volunteer().start().finish()
    assert (harness.finished, harness.kinds()) == (0, ["started", "failed"])
    assert releases(fake) == [("declined", "the hub refused the result: the outputs are too large")]


def test_after_hours_of_trying_it_gives_up(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(agent_module, "DELIVERY_SECONDS", 0.05)
    fake.replies["leases"] = [fake.offer(grant())]
    fake.usual["result"] = lambda _: response(502, LOGIN)
    harness = volunteer().start().finish()
    assert (harness.finished, harness.kinds()) == (0, ["started", "offline", "failed", "online"])
    assert "could not deliver the result: http://localhost:1 sent an answer (HTTP 502)" in harness.events[2].detail


def test_the_volunteer_hears_once_that_the_hub_is_away_and_once_that_it_is_back(
    fake: FakeHub, volunteer: Callable[..., Volunteer]
) -> None:
    """Also when nothing but a finished result is waiting for it."""
    fake.replies["leases"] = [fake.offer(grant())]
    fake.replies["result"] = [httpx.ConnectError("no route to host")] * 5
    harness = volunteer().start().finish()
    assert harness.kinds() == ["started", "offline", "online", "counted"]
    assert harness.events[1].detail == "cannot reach http://localhost:1: no route to host"


def test_a_full_disk_does_not_keep_a_finished_result_from_the_hub(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device", "/home/alice/state")

    fake.replies["leases"] = [fake.offer(grant())]
    monkeypatch.setattr(agent_module, "WITNESS_SECONDS", -1)
    attempts = iter([None, full, None])

    def update(witness: Any) -> None:
        if action := next(attempts, None):
            action()

    monkeypatch.setattr("csci.worker.witness.Witness.update", update)
    assert volunteer().start().finish().finished == 1


def test_a_hub_that_rewrote_its_log_gets_no_more_results(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    found = iter([False, True])

    def update(_: Any) -> None:
        if next(found):
            raise LogTampered("two histories")

    monkeypatch.setattr("csci.worker.witness.Witness.update", update)
    monkeypatch.setattr(agent_module, "WITNESS_SECONDS", -1)  # always, even if the clock has not moved
    fake.replies["leases"] = [fake.offer(grant(0))]
    with pytest.raises(LogTampered):
        volunteer().start().finish()
    assert votes(fake) == []


# --- inputs ---------------------------------------------------------------------------------------------


def test_damaged_files_are_fetched_again_but_not_forever(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    fake.replies["leases"] = [fake.offer(grant())]
    fake.replies["blobs"] = [response(200, b"kerne"), response(200, LOGIN)]
    assert volunteer().start().finish().finished == 1
    broken = grant(1, kernel=digest_bytes(b"never what it should be"))
    fake.usual["blobs"] = lambda _: response(200, b"something else")
    fake.replies["leases"] = [fake.offer(broken)]
    before = len(fake.named("blobs"))
    assert volunteer().start().finish().finished == 0
    assert len(fake.named("blobs")) - before == agent_module.MAX_DAMAGED
    assert releases(fake) == [("declined", f"{broken.unit.kernel} arrived damaged 3 times")]


def test_a_file_that_never_comes(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(agent_module, "DOWNLOAD_SECONDS", 0.05)
    fake.replies["leases"] = [fake.offer(grant(kernel=digest_bytes(b"lost")))]
    harness = volunteer().start().finish()
    assert "offline" not in harness.kinds(), "the hub is there, and only the file is not"
    ((reason, detail),) = releases(fake)
    assert reason == "declined"
    assert "could not fetch its inputs: cannot download" in detail
    assert len(fake.named("blobs")) > 2


def test_an_endless_file(fake: FakeHub, volunteer: Callable[..., Volunteer], tmp_path: Path) -> None:
    fake.replies["leases"] = [fake.offer(grant())]
    fake.usual["blobs"] = lambda _: response(200, endless())
    volunteer(max_input_bytes=10**6).start().finish()
    assert releases(fake) == [("declined", f"{digest_bytes(b'kernel')} arrived damaged 3 times")]
    assert list((tmp_path / "cache" / "blobs" / "incoming").iterdir()) == []


@pytest.mark.parametrize("stated", [None, 5, 7])
def test_a_hub_that_is_wrong_about_the_size_of_a_file(
    fake: FakeHub, volunteer: Callable[..., Volunteer], stated: int | None
) -> None:
    """Disk space and memory are reckoned with what it says. It must not get away with something else."""
    digest = digest_bytes(b"kernel")
    fake.replies["leases"] = [fake.offer(grant(sizes={} if stated is None else {digest: stated}))]
    assert volunteer().start().finish().finished == 0
    ((reason, detail),) = releases(fake)
    assert (reason, detail) == (
        "declined",
        {
            None: "the hub does not say how large its files are",
            5: f"{digest} arrived damaged 3 times",
            7: "the hub gave a wrong size for one of its files",
        }[stated],
    )


@pytest.mark.parametrize("damage", ["deleted", "changed"])
def test_a_cache_that_somebody_else_tidies_or_damages(
    fake: FakeHub, volunteer: Callable[..., Volunteer], damage: str
) -> None:
    """People clean up, and disks fail."""
    seen = []

    def compute(task: _Task) -> SandboxResult:
        kernel = harness._store.path(task.grant.unit.kernel)
        if not seen:
            kernel.unlink() if damage == "deleted" else kernel.write_bytes(b"kernal")
        seen.append(kernel.exists())
        assert harness._store.get(task.grant.unit.kernel) == b"kernel"
        return honest(task.grant.unit)

    fake.replies["leases"] = [fake.offer(grant())]
    harness = volunteer(compute)
    assert harness.start().finish().finished == 1
    assert len(seen) == len(fake.named("blobs")) == 2


def test_a_cache_that_never_keeps_anything(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    def compute(task: _Task) -> SandboxResult:
        harness._store.delete(task.grant.unit.kernel)
        harness._store.get(task.grant.unit.kernel)
        raise AssertionError("cannot happen")

    fake.replies["leases"] = [fake.offer(grant())]
    harness = volunteer(compute)
    harness.start().finish()
    assert releases(fake) == [("declined", "its inputs do not survive in the cache")]


def test_tidying_up_spares_what_running_tasks_need(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """With room for hardly more than that, files go as soon as nobody needs them, and not a moment earlier."""
    inputs = [bytes([number]) * 1000 for number in range(12)]
    fake.blobs |= {digest_bytes(data): data for data in inputs}
    lock, missing = threading.Lock(), []

    def compute(task: _Task) -> SandboxResult:
        for _ in range(5):
            time.sleep(0.002)
            for digest in (task.grant.unit.kernel, *task.grant.unit.files.values()):
                if digest not in harness._store:
                    with lock:
                        missing.append(digest)
        return honest(task.grant.unit)

    offers = [
        grant(n, files={"in/a": digest_bytes(inputs[n % 12]), "in/b": digest_bytes(inputs[(n * 5 + 1) % 12])})
        for n in range(24)
    ]
    fake.replies["leases"] = [fake.offer(offer) for offer in offers]
    harness = volunteer(compute, slots=4, memory_bytes=8192 * MIB, disk_bytes=2 * (4 * 2000 + len(b"kernel")))
    assert harness.start().finish().finished == 24
    assert missing == []
    assert sum(harness._store.size(digest) for digest in harness._store) <= 2000, "an eighth is kept"


def test_tasks_that_end_together_do_not_spare_each_others_files(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    harness = volunteer(slots=2, memory_bytes=4096 * MIB, disk_bytes=2 * len(b"kernel"))
    together, release = threading.Barrier(2), harness._shelf.release

    def release_together(task: str) -> None:
        release(task)
        together.wait(10)

    monkeypatch.setattr(harness._shelf, "release", release_together)
    fake.replies["leases"] = [fake.offer(grant(0), grant(1))]
    assert harness.start().finish().finished == 2
    assert list(harness._store) == []


def test_a_task_cannot_begin_while_files_are_being_deleted(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Otherwise it could find a file in the cache that is gone when it wants to read it."""
    harness = volunteer(disk_bytes=2 * len(b"kernel"))
    held: list[bool] = []
    trim = harness._store.trim

    def watched(*args: Any, **options: Any) -> int:
        held.append(harness._shelf._changed._is_owned())
        return trim(*args, **options)

    monkeypatch.setattr(harness._store, "trim", watched)
    fake.replies["leases"] = [fake.offer(grant(number)) for number in range(3)]
    assert harness.start().finish().finished == 3
    assert held == [True] * 4, "once at the beginning, and after every task"


def test_downloads_do_not_pile_up_when_nothing_gets_done(
    fake: FakeHub, volunteer: Callable[..., Volunteer], tmp_path: Path
) -> None:
    """The volunteer set aside so much of the disk. Tasks that fail use it as well."""

    def crash(_: _Task) -> SandboxResult:
        raise HostError("crashed", "")

    offers = []
    for number in range(6):
        data = bytes([number]) * 50_000
        fake.blobs[digest_bytes(data)] = data
        offers.append(fake.offer(grant(number, files={"in/data": digest_bytes(data)})))
    fake.replies["leases"] = offers
    harness = volunteer(crash, disk_bytes=200_000)
    harness.start().finish()
    assert sum(harness._store.size(digest) for digest in harness._store) <= 25_000
    harness._compiled.put(digest_bytes(b"one"), b"x" * 60_000)
    harness._compiled.put(digest_bytes(b"two"), b"x" * 60_000)
    everything = [file for file in (tmp_path / "cache").rglob("*") if file.is_file()]
    assert sum(file.stat().st_size for file in everything) <= 200_000, "compiled kernels need space as well"


def test_a_file_that_everybody_needs_is_downloaded_once(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """An interpreter, for example. Every slot of a large computer fetched its own copy, and each counted."""
    fake.replies["leases"] = [fake.offer(*(grant(number) for number in range(8)))]
    everybody = threading.Barrier(8)

    def compute(task: _Task) -> SandboxResult:
        everybody.wait(10)
        return honest(task.grant.unit)

    harness = volunteer(compute, slots=8, memory_bytes=16384 * MIB, disk_bytes=2 * len(b"kernel"))
    assert harness.start().finish().finished == 8
    assert len(fake.named("blobs")) == 1


def test_tasks_take_turns_if_their_files_do_not_fit_next_to_each_other(
    fake: FakeHub, volunteer: Callable[..., Volunteer]
) -> None:
    offers = []
    for number in range(4):
        data = bytes([number]) * 600
        fake.blobs[digest_bytes(data)] = data
        offers.append(grant(number, files={"in/data": digest_bytes(data)}))
    running, most, lock = 0, 0, threading.Lock()

    def compute(task: _Task) -> SandboxResult:
        nonlocal running, most
        with lock:
            running += 1
            most = max(most, running)
        time.sleep(0.02)
        with lock:
            running -= 1
        return honest(task.grant.unit)

    fake.replies["leases"] = [fake.offer(*offers)]
    harness = volunteer(compute, slots=4, memory_bytes=8192 * MIB, disk_bytes=2000)
    assert harness.start().finish().finished == 4
    assert most == 1
    assert releases(fake) == []


# --- this computer's own trouble ------------------------------------------------------------------------


def test_a_full_disk_is_not_the_tasks_fault(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The task goes back, may come again later, and the harness lives on."""
    left = iter([OSError(errno.ENOSPC, "No space left on device", "/home/alice/.cache/csci/blobs/ab"), MemoryError()])
    real = agent_module.HubClient.download

    def download(*args: Any) -> None:
        if (trouble := next(left, None)) is not None:
            raise trouble
        real(*args)

    monkeypatch.setattr(agent_module.HubClient, "download", download)
    fake.replies["leases"] = [fake.offer(grant())] * 3
    harness = volunteer().start().finish()
    assert (harness.finished, harness.kinds()) == (1, ["started", "failed"] * 2 + ["started", "counted"])
    assert "this computer has a problem: [Errno 28] No space left on device" in harness.events[1].detail
    assert "this computer has a problem: MemoryError" in harness.events[3].detail
    assert releases(fake) == [("cancelled", "")] * 2, "the hub is not told what this computer's files are called"


def test_what_a_crash_report_says_stays_here(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    def crash(_: _Task) -> SandboxResult:
        raise HostError("crashed", 'Traceback: File "/home/alice/.local/lib/python3.13/site-packages/csci/x.py"')

    def strange(_: _Task) -> SandboxResult:
        raise HostError("engine", "the engine does not work\x1b[2J")

    fake.replies["leases"] = [fake.offer(grant(0))]
    harness = volunteer(crash).start().finish()
    assert "/home/alice" in harness.events[-2].detail + harness.events[-1].detail
    fake.replies["leases"] = [fake.offer(grant(1))]
    volunteer(strange).start().finish()
    assert releases(fake) == [("crashed", ""), ("engine", "the engine does not work [2J")]
    said = "".join(str(heard) for heard in fake.heard)
    assert "/home/" not in said


# --- stopping -------------------------------------------------------------------------------------------


class Gate:
    """Holds a harness at one point until the test has done something to it."""

    def __init__(self, stage: str) -> None:
        self.stage, self.reached, self.open = stage, threading.Event(), threading.Event()

    def __call__(self, request: httpx.Request) -> None:
        if name_of(request.url.path) == self.stage:
            self._hold()

    def compute(self, task: _Task) -> SandboxResult:
        if self.stage == "compute":
            self.reached.set()
            return until(self.open)(task)
        return honest(task.grant.unit)

    def _hold(self) -> None:
        self.reached.set()
        assert self.open.wait(20)


STAGES = ["leases", "blobs", "compute", "outputs", "result"]


@pytest.mark.parametrize("stage", STAGES)
def test_draining_finishes_what_was_begun(fake: FakeHub, volunteer: Callable[..., Volunteer], stage: str) -> None:
    gate = Gate(stage)
    fake.usual["leases"] = lambda request: fake.sign(request, fake.offer(grant(len(fake.named("leases")))))
    harness = volunteer(gate.compute, gate).start()
    assert gate.reached.wait(10)
    harness.drain()
    gate.open.set()
    harness.finish(10)
    assert len(fake.named("leases")) == 1, "nothing new"
    if stage == "leases":  # it was not asked in time not to hand out anything
        assert (harness.kinds(), releases(fake)) == ([], [("shutdown", "")])
    else:
        assert (harness.kinds(), releases(fake)) == (["started", "counted"], [])


@pytest.mark.parametrize("stage", STAGES)
def test_abandoning_gives_everything_back(fake: FakeHub, volunteer: Callable[..., Volunteer], stage: str) -> None:
    gate = Gate(stage)
    fake.usual["leases"] = lambda request: fake.sign(request, fake.offer(grant(len(fake.named("leases")))))
    harness = volunteer(gate.compute, gate).start()
    assert gate.reached.wait(10)
    harness.abandon()
    if stage != "compute":
        gate.open.set()
    harness.finish(10)
    assert len(fake.named("leases")) == 1
    handed_in = len(votes(fake))
    assert handed_in + len(releases(fake)) == 1, "either way, the hub knows at once"
    assert harness.finished == handed_in == (1 if stage in ("outputs", "result") else 0)


@pytest.mark.parametrize("step", ["blobs", "outputs", "result"])
def test_abandoning_while_the_hub_is_away_does_not_take_hours(
    fake: FakeHub, volunteer: Callable[..., Volunteer], step: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("csci.worker.agent.random.uniform", lambda *_: 100.0)
    fake.replies["leases"] = [fake.offer(grant())]
    fake.usual[step] = httpx.ConnectError("no route to host")
    harness = volunteer().start()
    eventually(lambda: fake.named(step))
    harness.abandon()
    harness.finish(20)  # and not after the 100 seconds until the next attempt
    assert releases(fake) == [("shutdown", "")]
    assert harness.kinds() == ["started", "offline", "failed"]


def test_the_volunteer_hears_that_inputs_do_not_arrive(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    """For a quarter of an hour, a harness that could not download anything only said that it had started a task."""
    monkeypatch.setattr("csci.worker.agent.random.uniform", lambda *_: 0.001)
    fake.replies["leases"] = [fake.offer(grant())]
    fake.replies["blobs"] = [httpx.ConnectError("no route to host")] * 3
    harness = volunteer().start().finish()
    assert harness.kinds() == ["started", "offline", "online", "counted"]


def test_what_a_crash_says_in_the_end_is_what_counts(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    traceback = (
        "Traceback (most recent call last):\n" + '  File "x.py", line 1\n' * 50 + "ImportError: no module named x"
    )

    def crash(_: _Task) -> SandboxResult:
        raise HostError("crashed", traceback)

    fake.replies["leases"] = [fake.offer(grant())]
    harness = volunteer(crash).start().finish()
    (failed,) = (event for event in harness.events if event.kind == "failed")
    assert failed.detail.startswith("crashed: ... ")
    assert failed.detail.endswith("ImportError: no module named x")


@pytest.mark.parametrize(("size", "kept"), [(6_250, True), (6_251, False)])
def test_large_results_do_not_fill_the_disk(
    volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch, size: int, kept: bool
) -> None:
    """They are kept because the next task often needs them, but not at any price."""
    data = b"x" * size
    outputs = {"stdout": digest_bytes(data), "stderr": digest_bytes(b"")}
    outcome = Outcome(status="ok", reason="exit", exit_code=0, fuel=1, outputs=outputs)
    monkeypatch.setattr("csci.worker.agent.sandbox.run", lambda *_, **__: result_of(outcome, data))
    harness = volunteer(disk_bytes=100_000, slots=2)
    harness._store.put(b"kernel")
    result = Agent._execute(harness, _Task(grant()))
    assert result.execution.outputs["stdout"] == data
    assert (digest_bytes(data) in harness._store) == kept


def test_abandoning_between_two_uploads(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """The rest is not sent any more. That is no trouble with the network, and is not reported as such."""
    contents = {"stdout": b"one", "stderr": b"two"}
    outcome = Outcome(
        status="ok",
        reason="exit",
        exit_code=0,
        fuel=1,
        outputs={name: digest_bytes(data) for name, data in contents.items()},
    )
    gate = Gate("outputs")
    fake.replies["leases"] = [fake.offer(grant())]
    harness = volunteer(lambda _: result_of(outcome, *contents.values()), gate).start()
    assert gate.reached.wait(10)
    harness.abandon()
    gate.open.set()
    harness.finish(10)
    assert (len(fake.named("outputs")), releases(fake)) == (1, [("shutdown", "")])
    assert harness.kinds() == ["started", "failed"]


def test_abandoning_reaches_a_task_that_is_just_about_to_begin(
    fake: FakeHub, volunteer: Callable[..., Volunteer], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The harness has looked whether it should stop, and has not entered the task into its list yet."""

    def at_that_moment(offer: LeaseGrant) -> _Task:
        harness.abandon()
        return _Task(offer)

    monkeypatch.setattr(agent_module, "_Task", at_that_moment)
    fake.replies["leases"] = [fake.offer(grant())]
    harness = volunteer(until(threading.Event()))
    harness.start().finish(10)
    assert releases(fake) == [("shutdown", "")]


def test_abandoning_reaches_tasks_that_wait_for_memory(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    large = Limits(memory_bytes=1024 * MIB)
    fake.replies["leases"] = [fake.offer(grant(0, limits=large), grant(1, limits=large))]
    never = threading.Event()
    harness = volunteer(until(never), slots=2, memory_bytes=2048 * MIB).start()
    eventually(lambda: harness._memory_used)
    harness.abandon()
    harness.finish(10)
    assert releases(fake) == [("shutdown", "")] * 2


@pytest.mark.parametrize("stop", [Agent.drain, Agent.abandon])
def test_stopping_while_there_is_nothing_to_do(
    fake: FakeHub, volunteer: Callable[..., Volunteer], stop: Callable[[Agent], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("csci.worker.agent.random.uniform", lambda *_: 1.0)
    fake.usual["leases"] = {"leases": [], "retry_after": 600, "waiting": {}, "drained": False}
    harness = volunteer().start()
    eventually(lambda: harness.events)
    stop(harness)
    harness.finish(20)
    early = volunteer()
    stop(early)
    early.start().finish(20)
    assert len(fake.named("leases")) == 1


def test_so_many_tasks_and_no_more(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    numbers = iter(range(1000))

    def generous(request: httpx.Request) -> httpx.Response:
        wanted = fake.named("leases")[-1].message["slots"]
        return fake.sign(request, fake.offer(*(grant(next(numbers)) for _ in range(wanted))))

    fake.usual["leases"] = generous
    harness = volunteer(slots=4, memory_bytes=8192 * MIB, max_tasks=6).start().finish()
    assert harness.finished == next(numbers) == 6


def test_idle_means_that_nobody_is_computing_any_more(fake: FakeHub, volunteer: Callable[..., Volunteer]) -> None:
    """While others are still at it, there may be work again in a moment."""
    busy = {"leases": [], "retry_after": 1, "waiting": {"being computed by other volunteers": 1}, "drained": False}
    fake.replies["leases"] = [busy, busy, fake.offer(grant(0)), busy, fake.offer(grant(1))]
    harness = volunteer().start().finish()
    assert (harness.finished, len(fake.named("leases"))) == (2, 6)


# --- everything at once ---------------------------------------------------------------------------------


class Storm:
    """Loses, repeats, delays and garbles a third of everything, from the first request for work on."""

    def __init__(self, wire: Wire, seed: int) -> None:
        self.wire, self.luck, self.seen = wire, random.Random(seed), Counter[str]()
        self.raging = False

    def __call__(self, request: httpx.Request) -> httpx.Response | None:
        self.raging = self.raging or name_of(request.url.path) == "leases"
        if not self.raging or self.luck.random() > 0.35:
            return None
        trouble = self.luck.choice([self.lost, self.half_lost, self.repeated, self.replaced, self.garbled])
        self.seen[trouble.__name__] += 1
        return trouble(request)

    def lost(self, _: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("lost on the way there")

    def half_lost(self, request: httpx.Request) -> httpx.Response:
        self.wire(request)
        raise httpx.ReadTimeout("lost on the way back")

    def repeated(self, request: httpx.Request) -> httpx.Response:
        self.wire(request)
        return self.wire(request)

    def replaced(self, _: httpx.Request) -> httpx.Response:
        return response(self.luck.choice([200, 302, 404, 410, 502]), LOGIN)

    def garbled(self, request: httpx.Request) -> httpx.Response:
        answer = self.wire(request)
        return response(answer.status_code, answer.read()[:-1] + b"?", answer.headers)


@pytest.mark.parametrize("seed", range(3))
def test_a_computation_survives_a_terrible_network(tmp_path: Path, seed: int) -> None:
    """Three real harnesses, a real hub, and a third of all requests going wrong. The truth has to come out, once."""
    world = World(tmp_path / "hub", audit_rate=0, max_leases_per_newcomer=4, seed=seed)
    wire, run = Wire(world), world.submit(simple_graph(8))
    crowd, storms = [], [Storm(wire, 10 * seed + number) for number in range(3)]
    for number, storm in enumerate(storms):
        who, home = world.join(f"volunteer {number}", approved=True), tmp_path / f"home {number}"
        home.mkdir()
        client = Network(wire, [storm]).client(home, who, clock=world.clock)
        crowd.append(Volunteer(client, who, home, slots=2, memory_bytes=4096 * MIB, until_idle=False).start())
    deadline = time.monotonic() + 60
    while world.run_state(run) == "running":
        assert time.monotonic() < deadline, (world.node_states(run), [harness.events[-5:] for harness in crowd])
        world.pass_time(10)
        world.referee()
        time.sleep(0.01)
    for harness in crowd:
        harness.drain()
    for harness in crowd:
        harness.finish()
    assert world.run_state(run) == "succeeded"
    assert world.one("SELECT count(*) FROM votes WHERE verdict = 'rejected'") == 0
    assert world.one("SELECT max(n) FROM (SELECT count(*) AS n FROM votes GROUP BY job, worker)") == 1
    for unit, outcome in world.rows("SELECT unit, outcome FROM jobs"):
        assert outcome == honest(Unit.from_json(str(unit))).execution.outcome.to_canonical().decode()
    assert sum(len(storm.seen) for storm in storms) > 8, "and it was a terrible network"
    wire.close()
    world.hub.close()
