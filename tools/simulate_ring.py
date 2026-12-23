"""How often does a ring of colluding volunteers get a false result into a finished computation?

    uv run python tools/simulate_ring.py --tasks 300 --quorum 3 --worlds 48

docs/trust-model.md quotes the answer. The hub is the real one, with its default rules; only its clock and the computing are
simulated. Honest volunteers with a long record do the work. In the middle of it, as many keys as the quorum needs, with
records just as long, ask for tasks at the same moment, return all but one that every one of them was dealt, and sign the
same lie about that one.
"""

from __future__ import annotations

import argparse
import heapq
import itertools
import random
import sys
import tempfile
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))  # for tests.hub.world

from tests.hub.world import World, outcome_with, output_of, simple_graph, truth

from csci import quorum
from csci.identity import Identity
from csci.model import Outcome, Unit
from csci.protocol import LeaseGrant

TASK_SECONDS = 300.0
LONG_RECORD = 1000


def lie(unit: Unit) -> tuple[Outcome, list[bytes]]:
    return outcome_with(b"a lie about " + output_of(unit))


class Computation:
    """One world from the submission to the end. Everything that takes time is an entry in the agenda."""

    def __init__(self, root: Path, seed: int, tasks: int, copies: int, honest: int) -> None:
        # Nobody is ever away in here, so leases need not be kept alive.
        always_there = {"lease_seconds": 1e9, "max_lease_seconds": 1e9, "straggler_seconds": 1e8}
        self.world = World(root, seed=seed, idle_audits=True, **always_there)
        self.rng = random.Random(seed)  # noqa: S311 (a simulation has to be repeatable)
        self.agenda: list[tuple[float, int, Callable[[], None]]] = []
        self.order = itertools.count()
        self.referee_is_busy = False
        self.run = self.world.submit(simple_graph(tasks, verify=quorum(copies)))
        self.honest = [self.world.join(f"honest {number}", streak=LONG_RECORD) for number in range(honest)]
        self.ring = [self.world.join(f"ring {number}", streak=LONG_RECORD) for number in range(copies)]
        self.target = ""
        for who in self.honest:
            self.after(self.rng.random(), lambda who=who: self.ask(who))
        self.after(150, self.tick)
        self.after(self.rng.uniform(0.45, 0.65) * TASK_SECONDS * tasks * copies / honest, self.collude)

    def after(self, seconds: float, what: Callable[[], None]) -> None:
        heapq.heappush(self.agenda, (self.world.clock.time + seconds, next(self.order), what))

    def a_while(self) -> float:
        return TASK_SECONDS * self.rng.uniform(0.8, 1.2)

    # --- honest volunteers and the hub --------------------------------------------------------------------

    def ask(self, who: Identity) -> None:
        reply = self.world.ask(who)
        for grant in reply.leases:
            self.after(self.a_while(), lambda grant=grant: self.deliver(who, grant))
        if not reply.leases:
            self.after(max(60.0, reply.retry_after) * self.rng.uniform(0.8, 1.4), lambda: self.ask(who))

    def deliver(self, who: Identity, grant: LeaseGrant) -> None:
        self.world.answer(who, grant)
        self.referee()
        self.ask(who)

    def tick(self) -> None:
        with self.world.hub.db.write() as tx:  # stands for the heartbeats of those who are computing
            tx.execute("UPDATE workers SET seen_at = ?", (self.world.clock.time,))
        self.world.hub.tick()
        self.referee()
        self.after(150, self.tick)

    def referee(self) -> None:
        """One core of the hub's computer. When nothing waits, it audits what has been accepted."""
        if self.referee_is_busy or (review := self.world.hub.next_review("execute")) is None:
            return
        self.referee_is_busy = True

        def settle() -> None:
            outcome, outputs = truth(review.unit)
            for data in outputs:
                self.world.hub.blobs.put(data)
            self.world.hub.unit_executed(review, outcome, reproduced=True)
            self.referee_is_busy = False
            self.referee()

        self.after(self.a_while(), settle)

    # --- the ring -----------------------------------------------------------------------------------------

    def collude(self) -> None:
        hands = [{grant.unit.key: grant for grant in self.world.lease(who, 256)} for who in self.ring]
        common = sorted(set(hands[0]).intersection(*hands[1:]))
        self.target = common[0] if common else ""
        for who, hand in zip(self.ring, hands, strict=True):
            for key, grant in hand.items():
                if key != self.target:
                    self.world.give_up(who, grant, "shutdown")
        if not common:
            self.after(10, self.collude)
            return
        for who, hand in zip(self.ring, hands, strict=True):
            self.after(TASK_SECONDS, lambda who=who, grant=hand[self.target]: self.world.answer(who, grant, lie))

    # --- the end ------------------------------------------------------------------------------------------

    def ends_with_a_false_result(self) -> bool:
        while self.world.run_state(self.run) == "running":
            self.world.clock.time, _, what = heapq.heappop(self.agenda)
            what()
        if not self.target:
            return False  # everything was done before the ring was dealt a common task
        ((unit, outcome),) = self.world.rows("SELECT unit, outcome FROM jobs WHERE unit_key = ?", self.target)
        false = Outcome.from_json(str(outcome)) != truth(Unit.from_json(str(unit)))[0]
        return false and self.world.run_state(self.run) == "succeeded"


def one_world(seed: int, tasks: int, copies: int, honest: int) -> bool:
    with tempfile.TemporaryDirectory(prefix="csci-ring-") as root:
        computation = Computation(Path(root), seed, tasks, copies, honest)
        try:
            return computation.ends_with_a_false_result()
        finally:
            computation.world.hub.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name, default in (("tasks", 300), ("quorum", 3), ("honest", 20), ("worlds", 12)):
        parser.add_argument(f"--{name}", type=int, default=default)
    args = parser.parse_args()
    with ProcessPoolExecutor() as pool:
        same = ([value] * args.worlds for value in (args.tasks, args.quorum, args.honest))
        fooled = sum(pool.map(one_world, range(args.worlds), *same))
    share = 1 / args.tasks
    expected = 1 - (1 - share**args.quorum) ** args.tasks
    print(
        f"{fooled} of {args.worlds} computations of {args.tasks} tasks with quorum({args.quorum}) ended with a false result. "
        f"The ring did {share:.2%} of the work. If chance alone dealt it the same task: {expected:.4%}."
    )


if __name__ == "__main__":
    main()
