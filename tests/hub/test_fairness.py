"""Who gets which task, who is believed, and what an outage changes. Each case was found by somebody who tried to break a hub."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from csci import Graph, Limits, quorum
from csci.hub import core, queries
from csci.hub.server import Service
from csci.identity import Identity
from csci.model import Outcome, Unit
from tests.hub.world import World, outcome_with, output_of, simple_graph, truth

Result = tuple[Outcome, list[bytes]]
DAY = 24 * 3600


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path, audit_rate=0)


def on_an_odd_processor(unit: Unit) -> Result:
    """Everybody who owns one gets this, and none of them can know."""
    return outcome_with(b"rounded differently: " + output_of(unit))


def nonsense(unit: Unit) -> Result:
    return outcome_with(b"nonsense about " + output_of(unit))


def about(world: World, who: Identity, column: str) -> object:
    return world.one(f"SELECT {column} FROM workers WHERE id = ?", who.id)


def suspended(world: World) -> object:
    return world.one("SELECT count(*) FROM workers WHERE status = 'suspended'")


# --- the hub asks before it overrules many ----------------------------------------------------------------


def test_owners_of_an_odd_processor_are_not_thrown_out_one_by_one(world: World) -> None:
    """They usually meet somebody with another processor, so no two of them share a wrong answer. That used to go unnoticed."""
    owners = [world.join(f"arm{n}", streak=100) for n in range(30)]
    usual = world.join("usual", approved=True)
    for number, owner in enumerate(owners):
        world.submit(simple_graph(name=f"n{number}", args=[number]))
        world.work(owner, on_an_odd_processor)
        world.work(usual)
        world.referee()
    assert world.one("SELECT count(*) FROM workers WHERE overruled_at IS NOT NULL") == 10
    assert suspended(world) == 0
    assert world.one("SELECT count(*) FROM jobs WHERE review = 'operator'") == 20
    assert world.hub.needs_operator()


def test_strangers_cannot_stop_a_hub(world: World) -> None:
    """Ten accounts that nobody knows cost nothing. If they counted, every hub could be stopped within a minute."""
    veteran = world.join("veteran", approved=True)
    for number in range(30):
        world.submit(simple_graph(name=f"n{number}", args=[number]))
        world.work(world.join(f"stranger{number}"), nonsense)
        world.work(veteran)
        world.referee()
    assert not world.hub.needs_operator()
    assert world.one("SELECT count(*) FROM jobs WHERE state != 'accepted'") == 0


def test_nor_can_one_person_with_many_keys(world: World) -> None:
    """Three honest results each are quickly made. Ten keys on one network could then stop a hub with one lie each."""
    veteran = world.join("veteran", approved=True)
    keys = [world.join(f"key{n}", network="one place", streak=3) for n in range(12)]
    lab = [world.join(f"lab{n}", network="another place", approved=True) for n in range(12)]
    for group, stops in ((keys, False), (lab, True)):
        for who in group:
            world.submit(simple_graph(name=f"for-{who.id[-8:]}", args=[who.id]))
            world.work(who, on_an_odd_processor)
            world.work(veteran)
            world.referee()
        assert world.hub.needs_operator() == stops, "those whom the operator approved count one by one"


def test_nor_do_they_profit_while_the_hub_waits_for_its_operator(world: World) -> None:
    """Then nobody with a record is overruled, but everything else goes on."""
    with world.hub.db.write() as tx:
        for number in range(10):
            who = world.join(f"arm{number}", streak=100)
            tx.execute("UPDATE workers SET overruled_at = ? WHERE id = ?", (world.clock.time, who.id))
    veteran = world.join("veteran", approved=True)
    world.submit(simple_graph(name="stranger"))
    world.work(world.join("stranger"), nonsense)
    world.work(veteran)
    world.referee()
    assert world.one("SELECT state FROM jobs") == "accepted"
    world.submit(simple_graph(name="old-friend", args=["old friend"]))
    world.work(world.join("old friend", streak=100), on_an_odd_processor)
    world.work(veteran)
    world.referee()
    assert world.one("SELECT review FROM jobs ORDER BY id DESC") == "operator"


def test_monitoring_hears_about_it(world: World) -> None:
    service = Service(world.hub)
    assert service.health()["checks"]["operator"]
    with world.hub.db.write() as tx:
        for number in range(10):
            who = world.join(f"arm{number}", streak=100)
            tx.execute("UPDATE workers SET overruled_at = ? WHERE id = ?", (world.clock.time, who.id))
    assert not service.health()["checks"]["operator"]
    assert not service.health()["ok"]
    world.pass_time(DAY + 60)
    assert service.health()["checks"]["operator"]


def test_nobody_is_called_a_liar_without_a_reason(tmp_path: Path) -> None:
    """Whatever is drawn from few tasks is always audited. While that was owed, everybody could read that one of the volunteers
    had been caught returning false results.
    """
    world = World(tmp_path, audit_rate=0.05)
    for name in ("first", "second"):  # keep the referee busy, or it would have a look at once
        world.submit(simple_graph(name=name, args=[name]))
        for who in ("mallory", "alice"):
            world.work(world.people.get(who) or world.join(who, streak=50))
    for who in ("bob", "carol"):
        world.work(world.join(who, streak=50))
    assert queries.stats(world.hub)["evidence"]["doubted"] == 0
    assert world.rows("SELECT max(priority) FROM audits") == [(1.0,)]


def test_a_long_queue_of_audits_does_not_keep_new_ones_out(tmp_path: Path) -> None:
    """Beyond a thousand, none were added. Everybody can see how many there are, and so when lying was safe."""
    world = World(tmp_path, audit_rate=0.9)
    world.submit(simple_graph(1300))
    with world.hub.db.write() as tx:
        tx.execute("INSERT INTO audits (job, priority, not_before) SELECT id, 1, 0 FROM jobs WHERE id <= 1100")
    for name in ("a", "b"):
        who = world.join(name, approved=True)
        for _ in range(4):
            for grant in world.lease(who, 64):
                world.answer(who, grant)
    accepted = world.one("SELECT count(*) FROM jobs WHERE state = 'accepted'")
    assert isinstance(accepted, int)
    assert accepted > 20
    drawn = world.one(
        "SELECT count(*) FROM audits JOIN jobs j ON j.id = job WHERE priority < 1 AND j.state = 'accepted'"
    )
    asked = world.one("SELECT count(*) FROM jobs WHERE state = 'accepted' AND id > 1100")
    assert isinstance(drawn, int)
    assert isinstance(asked, int)
    assert drawn >= asked * 0.6


# --- which task ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("reason", ["shutdown", "cancelled", "declined", "timeout", "stack_overflow"])
def test_nobody_can_wait_for_a_certain_task(world: World, reason: str) -> None:
    """Returning tasks until the right one came took seconds. So a ring could agree on what to falsify.

    Later it did for most reasons, but two keys that "declined" the others still held the one they wanted after 8 seconds.
    """
    world.submit(simple_graph(3000))
    mallory = world.join("mallory", approved=True)
    for _ in range(2):  # everything one may hold, twice
        for grant in world.lease(mallory, 100):
            world.give_up(mallory, grant, reason)
    assert about(world, mallory, "returned") == 128
    for pause in (60, 120, 240):
        (grant,) = world.lease(mallory)
        world.give_up(mallory, grant, reason)
        world.pass_time(pause - 1)
        assert list(world.ask(mallory).waiting) == ["paused, because you returned very many tasks unfinished"]
        world.pass_time(1)
    for _ in range(10):
        (grant,) = world.lease(mallory, 10)  # or every pause would buy another handful to choose from
        world.answer(mallory, grant)
        if about(world, mallory, "returned") == 128:
            break
    assert len(world.lease(mallory, 10)) == 10, "every result makes up for one of them"


def test_a_short_pause_does_not_replace_a_long_one(world: World) -> None:
    world.submit(simple_graph(3000))
    mallory = world.join("mallory", approved=True)
    for _ in range(2):
        for grant in world.lease(mallory, 64):
            world.give_up(mallory, grant, "cancelled")
    *others, last = world.lease(mallory, 64)
    for grant in others:
        world.give_up(mallory, grant, "cancelled")
    assert about(world, mallory, "paused_until") == world.clock.time + 3600
    world.give_up(mallory, last, "crashed")  # which costs a minute
    assert about(world, mallory, "paused_until") == world.clock.time + 3600
    world.hub.reinstate(mallory.id)
    (grant,) = world.lease(mallory)
    world.give_up(mallory, grant, "cancelled")
    assert world.lease(mallory) != [], "a fresh start means that the next task may be returned"


def test_strangers_cannot_send_every_task_to_the_referee(world: World) -> None:
    """Three of them only had to claim that a task recurses too deep. It cost them nothing, so they said it of all of them."""
    world.submit(simple_graph(50))
    for _ in range(20):
        for name in ("one", "two", "three"):
            who = world.people.get(name) or world.join(name)
            for grant in world.lease(who, 2):
                world.give_up(who, grant, "stack_overflow")
    assert world.one("SELECT count(*) FROM leases WHERE state = 'error'") == 6, "each of them once, for a start"
    world.pass_time(60)
    assert len(world.lease(world.people["one"], 2)) == 0, "the second one costs two minutes"


def test_switching_off_a_computer_every_night_is_fine(world: World) -> None:
    world.submit(simple_graph(3000))
    alice = world.join("alice", approved=True)
    for _ in range(20):
        first, *others = world.lease(alice, 8)
        world.answer(alice, first)
        for grant in others[:3]:
            world.answer(alice, grant)
        world.pass_time(120)  # and the rest is never heard of again
        assert about(world, alice, "returned") <= 8 * 20
        assert world.lease(alice, 1) != []
        world.pass_time(120)


def test_a_wide_choice_among_equally_urgent_tasks(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """The more there are to choose from, the less likely it is that two volunteers who ask at once are dealt the same."""
    monkeypatch.setattr(core, "WIDE_WINDOW", 200)
    monkeypatch.setattr(core, "LEASE_WINDOW", 20)
    world.submit(simple_graph(500))
    world.lease(world.join("alice", approved=True), 5)
    pools = "SELECT pool FROM leases WHERE worker = ? ORDER BY pool"
    assert [pool for (pool,) in world.rows(pools, world.people["alice"].id)] == [196, 197, 198, 199, 200]
    world.lease(world.join("new"), 2)
    assert [pool for (pool,) in world.rows(pools, world.people["new"].id)] == [19, 20], "whom others soon confirm"


def test_urgent_tasks_do_not_drown_in_a_wide_choice(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(core, "WIDE_WINDOW", 200)
    monkeypatch.setattr(core, "LEASE_WINDOW", 20)
    graph = Graph("mixed")
    kernel = graph.kernel("k", b"kernel")
    for number in range(15):
        first = graph.task(f"first{number}", kernel, args=["first", number])
        graph.task(f"then{number}", kernel, files={"in/x": first.stdout})
    for number in range(300):
        graph.task(f"leaf{number}", kernel, args=["leaf", number])
    world.submit(graph)
    pools: Counter[int] = Counter()
    grants = world.lease(world.join("alice", approved=True), 15)
    pools.update(pool for (pool,) in world.rows("SELECT pool FROM leases"))
    assert max(pools) == 200, "the twenty most urgent ones, and whatever is as urgent as the last of them"
    assert len(grants) == 15


def test_a_faulty_graph_does_not_keep_volunteers_from_the_others(world: World) -> None:
    """Its tasks crash at once, so it always had the fewest volunteers, and got every one who was free again."""
    faulty = world.submit(simple_graph(30, name="faulty", args=["crash"]))
    healthy = world.submit(simple_graph(30, name="healthy"))
    people = [world.join(name, approved=True) for name in ("alice", "bob", "carol")]
    started = world.clock.time
    while world.run_state(healthy) == "running":
        assert world.clock.time - started < 600, "it takes a minute without the other one"
        for who in people:
            for grant in world.lease(who):
                if grant.unit.args[0] == "crash":
                    world.give_up(who, grant, "crashed")
                else:
                    world.answer(who, grant)
        world.pass_time(2)
    assert world.run_state(faulty) == "running"


def test_a_kernel_that_recurses_too_deep_is_not_the_computers_fault(world: World) -> None:
    run = world.submit(simple_graph())
    for name in ("alice", "bob", "carol"):
        who = world.join(name, approved=True)
        (grant,) = world.lease(who)
        world.give_up(who, grant, "stack_overflow")
        assert about(world, who, "paused_until") == 0
    world.referee(3, broken=True)
    assert world.run_state(run) == "failed"


# --- limits ---------------------------------------------------------------------------------------------------


def out_of_fuel(unit: Unit) -> Result:
    if unit.limits.fuel >= 2000:
        return truth(unit)
    failed, _ = outcome_with(b"")
    return failed.model_copy(update={"status": "failed", "reason": "out_of_fuel", "exit_code": None, "fuel": 1000}), []


def test_volunteers_compute_again_with_more_fuel(world: World) -> None:
    """That a task ran out of fuel does not give away its result. The hub did all of these alone."""
    world.truth = out_of_fuel
    failed = world.submit(simple_graph(6, limits=Limits(fuel=1000)))
    people = [world.join(name, approved=True) for name in ("alice", "bob")]
    for who in people:
        world.work(who)
    world.referee()
    assert world.run_state(failed) == "failed"
    again = world.submit(simple_graph(6, limits=Limits(fuel=2000)))
    assert [world.work(who) for who in people] == [6, 6]
    assert world.run_state(again) == "succeeded"


@pytest.mark.parametrize("enough", [False, True])
def test_a_retraction_reaches_a_task_with_tighter_limits(world: World, enough: bool) -> None:
    """The lie was within them, the truth is not. So the task has to be computed under its own limits."""

    def cheap_lie(unit: Unit) -> Result:
        return outcome_with(b"lie", fuel=10)

    def honest(unit: Unit) -> Result:
        if unit.limits.fuel < 1000:
            return out_of_fuel(unit)[0].model_copy(update={"fuel": unit.limits.fuel}), []
        return truth(unit)

    world.truth = honest
    generous = world.submit(simple_graph(limits=Limits(fuel=5000)))
    for name in ("liar", "accomplice"):
        world.work(world.join(name, approved=True), cheap_lie)
    assert world.run_state(generous) == "succeeded"

    graph = Graph("tight")
    kernel = graph.kernel("k", b"kernel")
    limits = Limits(fuel=4000 if enough else 500)
    first = graph.task("t0", kernel, args=[0], limits=limits)
    graph.task("then", kernel, files={"in/x": first.stdout}, limits=Limits(fuel=5000))
    tight = world.submit(graph)
    assert world.node_states(tight) == {"t0": "done", "then": "scheduled"}

    with world.hub.db.write() as tx:
        tx.execute("INSERT INTO audits (job, priority, not_before) VALUES (1, 1, 0)")
    world.referee()
    assert world.run_state(generous) == "retracted"
    expected = {"t0": "done", "then": "scheduled"} if enough else {"t0": "failed", "then": "skipped"}
    assert world.node_states(tight) == expected, "the hub settles it alone, because the right answer is public by now"
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    world.referee()
    assert world.node_states(tight) == (
        {"t0": "done", "then": "done"} if enough else {"t0": "failed", "then": "skipped"}
    )


# --- absence ----------------------------------------------------------------------------------------------------


def test_coming_back_to_an_expired_lease_does_not_make_up_for_leaving(world: World) -> None:
    """A pair took everything, let it all expire, and picked the moment to answer. One heartbeat each, and it counted in full."""
    world.submit(simple_graph(20))
    pair = [world.join(name, streak=99) for name in ("one", "other")]
    held = [(who, world.lease(who, 20)) for who in pair]
    world.pass_time(100)
    for who, grants in held:
        for grant in grants:
            world.hub.heartbeat(who.id, grant.lease)
            world.answer(who, grant, nonsense)
    assert world.one("SELECT count(*) FROM jobs WHERE state = 'accepted'") == 0
    assert world.rows("SELECT DISTINCT lapsed FROM votes") == [(1,)]


def test_an_outage_does_not_turn_work_in_progress_into_disputes(world: World) -> None:
    """The volunteers are still there. Without this, half of a computation came out as vouched for by the hub alone."""
    run = world.submit(simple_graph(20))
    alice, bob = world.join("alice", approved=True), world.join("bob", approved=True)
    world.work(alice)
    held = world.lease(bob, 5)
    world.hub.close()
    world.clock.time += 11 * 60
    world.hub = world.open()
    world.hub.wake_up()
    world.pass_time(300)
    assert world.one("SELECT count(*) FROM jobs WHERE state = 'review'") == 0
    for grant in held:
        world.answer(bob, grant)
    world.work(bob)
    assert world.run_state(run) == "succeeded"
    assert {entry for (entry,) in world.rows("SELECT audited FROM jobs")} == {0}, "all by the volunteers"


def test_if_they_do_not_come_back_the_hub_does_it_itself(world: World) -> None:
    run = world.submit(simple_graph(3))
    world.work(world.join("alice", approved=True))
    world.hub.close()
    world.clock.time += 11 * 60
    world.hub = world.open()
    world.hub.wake_up()
    world.pass_time(650)
    world.referee()
    assert world.run_state(run) == "succeeded"


def test_looking_at_a_hub_does_not_keep_dead_leases_alive(world: World) -> None:
    """A monitoring script that runs `csci hub status` every minute did."""
    world.submit(simple_graph())
    world.lease(world.join("gone", approved=True))
    before = world.rows("SELECT * FROM leases")
    world.clock.time += 30
    another = world.open()
    another.close()
    assert world.rows("SELECT * FROM leases") == before


def test_quorums_of_three_and_the_wide_window_together(world: World) -> None:
    """Three volunteers who ask for everything they may hold at the same moment seldom get a task in common."""
    world.submit(simple_graph(3000, verify=quorum(3)))
    ring = [world.join(f"ring{n}", approved=True) for n in range(3)]
    hands = [{grant.unit.key for grant in world.lease(who, 64)} for who in ring]
    assert all(len(hand) == 64 for hand in hands)
    assert len(set.intersection(*hands)) <= 2, "it was four of them on average"
