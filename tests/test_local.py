from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from csci import Graph, Limits, certificate
from csci.blobs import BlobStore
from csci.local import NodeResult, run_graph
from csci.model import CHALLENGE_ENV, Unit
from csci.runtime import sandbox
from csci.runtime.sandbox import SandboxResult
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


def test_a_failing_kernel_gets_to_explain_itself(tmp_path: Path) -> None:
    complain = wat("""
    (module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (data (i32.const 1024) "\\10\\04\\00\\00\\0c\\00\\00\\00")
      (data (i32.const 1040) "bad\\1b[2Jinput")
      (func (export "_start")
        (drop (call $write (i32.const 2) (i32.const 1024) (i32.const 1) (i32.const 1032)))
        (call $exit (i32.const 3))))
    """)
    graph = Graph("g")
    good, bad = graph.kernel("good", HELLO), graph.kernel("complain", complain)
    graph.task("kernel", bad)
    graph.task("checker", good, verify=certificate(bad, outputs=["stdout"]))
    results = run(graph, tmp_path)
    assert (results["kernel"].detail, results["kernel"].message) == ("exited with status 3", "bad [2Jinput")
    assert results["checker"].message == "bad [2Jinput", "and terminal control sequences are defused"
    outcome = results["checker"].outcome
    assert outcome is not None
    assert results["checker"].fuel > 10_000 > outcome.fuel == 0, "the author learns what the certificate leaves out"


def test_host_problems_are_reported(tmp_path: Path) -> None:
    spin = wat('(module (memory (export "memory") 1) (func (export "_start") (loop $l (br $l))))')
    graph = Graph("g")
    graph.task("slow", graph.kernel("spin", spin), limits=Limits(fuel=10**15))
    result = run(graph, tmp_path, wall_seconds=1)["slow"]
    assert (result.state, result.outcome) == ("failed", None)
    assert "timeout" in result.detail


def test_every_run_of_a_checker_gets_another_challenge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Whoever develops a checker that samples should see it accept under more than one."""
    original, challenges = sandbox.run, []

    def note(unit: Unit, *args: Any, **options: Any) -> SandboxResult:
        challenges.append(unit.env.get(CHALLENGE_ENV))
        return original(unit, *args, **options)

    monkeypatch.setattr("csci.local.sandbox.run", note)
    graph = Graph("g")
    kernel = graph.kernel("k", HELLO)
    for number in range(3):
        graph.task(f"t{number}", kernel, args=[number], verify=certificate(kernel, outputs=["stdout"]))
    results = run(graph, tmp_path)
    assert {result.state for result in results.values()} == {"done"}
    given = [challenge for challenge in challenges if challenge is not None]
    assert len(set(given)) == len(given) == 3
