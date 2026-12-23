from __future__ import annotations

from pathlib import Path

import pytest

from csci import Graph, Limits, certificate
from csci.blobs import BlobStore
from csci.local import NodeResult, run_graph
from tests.conftest import HELLO, wat

FAIL = wat('(module (memory (export "memory") 1) (func (export "_start") unreachable))')
QUIET = wat('(module (memory (export "memory") 1) (func (export "_start")))')


def run(graph: Graph, tmp_path: Path, **options: int) -> dict[str, NodeResult]:
    store = BlobStore(tmp_path)
    for data in graph.blobs.values():
        store.put(data)
    return run_graph(graph.plan(), store, **options)


def test_failures_skip_dependents_only(tmp_path: Path) -> None:
    graph = Graph("g")
    good, bad, quiet = graph.kernel("good", HELLO), graph.kernel("bad", FAIL), graph.kernel("quiet", QUIET)
    broken = graph.task("broken", bad)
    fine = graph.task("fine", good)
    graph.task("after-broken", good, files={"in/x": broken.stdout, "in/y": fine.stdout})
    graph.task("after-fine", good, files={"in/x": fine.stdout})
    silent = graph.task("silent", quiet)
    graph.task("needs-output", good, files={"in/x": silent.out("result.txt")})
    graph.task("needs-stdout", good, files={"in/x": silent.stdout})
    results = run(graph, tmp_path, jobs=3)
    assert {node: result.state for node, result in results.items()} == {
        "broken": "failed",
        "fine": "done",
        "after-broken": "skipped",
        "after-fine": "done",
        "silent": "done",
        "needs-output": "failed",
        "needs-stdout": "done",
    }
    assert results["broken"].detail == "crashed: unreachable"
    assert "did not produce 'out/result.txt'" in results["needs-output"].detail


@pytest.mark.parametrize(("checker", "state"), [(QUIET, "done"), (FAIL, "failed")])
def test_certificates_are_checked(tmp_path: Path, checker: bytes, state: str) -> None:
    graph = Graph("g")
    graph.task("claim", graph.kernel("k", HELLO), verify=certificate(graph.kernel("c", checker), outputs=["stdout"]))
    result = run(graph, tmp_path)["claim"]
    assert result.state == state
    assert result.outcome is not None
    if state == "done":
        assert result.outcome.outputs.keys() == {"stdout"}, "only what the checker saw is certified"
        assert result.outcome.fuel == 0


def test_host_problems_are_reported(tmp_path: Path) -> None:
    spin = wat('(module (memory (export "memory") 1) (func (export "_start") (loop $l (br $l))))')
    graph = Graph("g")
    graph.task("slow", graph.kernel("spin", spin), limits=Limits(fuel=10**15))
    result = run(graph, tmp_path, wall_seconds=1)["slow"]
    assert (result.state, result.outcome) == ("failed", None)
    assert "timeout" in result.detail
