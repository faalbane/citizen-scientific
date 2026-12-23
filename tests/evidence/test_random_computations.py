"""Random graphs with random lies in them, signed by random people."""

from __future__ import annotations

import random
from collections.abc import Callable

from csci import Graph, certificate, quorum
from csci.evidence import AcceptEntry
from csci.model import Outcome, Policy, Unit
from tests.evidence.conftest import Bench
from tests.evidence.forge import ALICE, BOB, CAROL, DIVIDES, FACTOR, SMALL, TRACE, Forge, Served, u32


def random_graph(rng: random.Random) -> Graph:
    """Tasks that read from up to two tasks before them. Some look for a factor instead, and get a certificate."""
    graph = Graph("random")
    trace, factor, divides = (graph.kernel(*k) for k in (("trace", TRACE), ("factor", FACTOR), ("divides", DIVIDES)))
    checked = certificate(divides, outputs=["stdout"], limits=SMALL)
    tasks = []
    for index in range(rng.randint(1, 6)):
        if rng.random() < 0.3:
            number = rng.choice([15, 77, 91])
            task = graph.task(f"f{index}", factor, files={"in/n": u32(number)}, limits=SMALL, verify=checked)
        else:
            sources = rng.sample(tasks, min(len(tasks), rng.randint(0, 2)))
            files = {f"in/{name}": source.stdout for name, source in zip("ab", sources, strict=False)}
            votes = quorum(rng.randint(1, 3))
            task = graph.task(f"t{index}", trace, args=[index], files=files, limits=SMALL, verify=votes)
        tasks.append(task)
    return graph


def random_receipts(forge: Forge, rng: random.Random) -> Callable[[Unit, Policy, Outcome], int]:
    """Receipts with up to three votes for the result, and sometimes one against it."""

    def accept(unit: Unit, policy: Policy, outcome: Outcome) -> int:
        people = rng.sample([ALICE, BOB, CAROL], 3)
        votes = [forge.vote(who, unit, policy, outcome) for who in people[: rng.randint(0, 3)]]
        other = forge.lie(outcome, b"something else")
        dissent = [forge.vote(who, unit, policy, other) for who in people[len(votes) :] if rng.random() < 0.3]
        return forge.accept(unit, policy, outcome, votes, dissent)

    return accept


def test_every_lie_that_is_looked_at_is_found(bench: Bench) -> None:
    """The fixture checks that every report is true. This checks that reports are not too modest either."""
    verdicts = set()
    for seed in range(20):
        rng, forge = random.Random(seed), Forge()
        accept = random_receipts(forge, rng)
        if rng.random() < 0.3:
            forge.run(random_graph(rng), accept=accept)  # an earlier run, parts of which may be used again
        graph = random_graph(rng)
        nodes = graph.plan().nodes
        # 1 is never a proper factor. 7 and 5 can be, but the kernel would have found a smaller one.
        lies = {
            name: u32(rng.choice([1, 5, 7])) if name[0] == "f" else b"a lie" for name in nodes if rng.random() < 0.15
        }
        parts = forge.run(graph, accept=accept, lies=lies)
        receipts = {name: AcceptEntry.from_wire(parts.entries[index]) for name, index in parts.index["nodes"].items()}
        false = {name for name, r in receipts.items() if r.outcome != forge.truth(r.unit, nodes[name].policy)}

        report = bench.verify(parts, replay="all", online=rng.choice([None, Served(forge)]))
        assert report.verdict == ("failed" if false else "proven"), seed
        report = bench.verify(parts, replay=rng.choice([0, 1, 2, "auto"]), hub_key=rng.choice([None, forge.hub.id]))
        verdicts.add(report.verdict)
        if report.verdict == "failed":
            assert false, seed
        else:
            assert "recomputed" not in {report.levels[name] for name in false}, seed
    assert verdicts == {"proven", "consistent", "unproven", "failed"}
