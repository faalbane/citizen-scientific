from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from csci import Graph, GraphError, certificate, quorum
from csci.canonical import digest_bytes
from csci.dag import MissingOutput, checker_unit, plan, resolve, satisfies
from csci.model import CertificatePolicy, Limits, Manifest, Outcome, Unit

D = digest_bytes(b"kernel")


def manifest(edges: dict[str, list[str]], **changes: object) -> Manifest:
    nodes = [
        {"id": node, "kernel": D, "files": {f"in/{parent}": {"node": parent, "output": "stdout"} for parent in parents}}
        for node, parents in edges.items()
    ]
    base = {"runtime": "r", "name": "test", "title": "Test", "kernels": {"k": {"digest": D}}, "nodes": nodes}
    return Manifest.from_wire({**base, **changes})


@given(
    st.integers(1, 40).flatmap(lambda n: st.lists(st.sets(st.integers(0, n - 1), max_size=4), min_size=n, max_size=n))
)
def test_random_dags(raw: list[set[int]]) -> None:
    # Edges only ever point from lower to higher numbers, so this is always acyclic.
    edges = {f"n{i}": [f"n{j}" for j in sorted(parents) if j < i] for i, parents in enumerate(raw)}
    shuffled = dict(sorted(edges.items(), key=lambda item: digest_bytes(item[0].encode())))
    result = plan(manifest(shuffled))
    position = {node: index for index, node in enumerate(result.order)}
    assert sorted(result.order) == sorted(edges)
    for node, parents in edges.items():
        for parent in parents:
            assert position[parent] < position[node]
            assert result.height[parent] > result.height[node]
            assert node in result.children[parent]
    assert set(result.sinks) == {node for node in edges if not any(node in parents for parents in edges.values())}


@pytest.mark.parametrize(
    ("edges", "message"),
    [
        ({"a": ["a"]}, "cycle"),
        ({"a": ["b"], "b": ["a"]}, "cycle"),
        ({"ok": [], "a": ["c", "ok"], "b": ["a"], "c": ["b"], "after": ["c"]}, "cycle"),
        ({"a": ["ghost"]}, "unknown task 'ghost'"),
    ],
)
def test_malformed_graphs(edges: dict[str, list[str]], message: str) -> None:
    with pytest.raises(GraphError, match=message):
        plan(manifest(edges))


def test_duplicate_ids_and_unlisted_kernels() -> None:
    wire = manifest({"a": []}).to_wire()
    with pytest.raises(GraphError, match="duplicate"):
        plan(Manifest.from_wire({**wire, "nodes": wire["nodes"] * 2}))
    with pytest.raises(GraphError, match="not listed"):
        plan(Manifest.from_wire({**wire, "kernels": {"k": {"digest": digest_bytes(b"other")}}}))


def test_very_long_chains_do_not_recurse() -> None:
    size = 20_000
    edges = {f"n{i}": ([f"n{i - 1}"] if i else []) for i in range(size)}
    assert plan(manifest(edges)).height["n0"] == size


@pytest.mark.parametrize(
    "changes",
    [
        {"title": "evil\x1b[2J"},
        {"title": "two\nlines"},
        {"title": "\u202egnp.exe"},
        {"description": "bell\x07"},
        {"url": "javascript:alert(1)"},
        {"name": "../x"},
        {"name": "x\n"},
        {"schema": "csci/manifest/v2"},
        {"nodes": []},
        {"extra": 1},
    ],
)
def test_hostile_manifest_text(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        manifest({"a": []}, **changes)


def outcome(**outputs: str) -> Outcome:
    named = {name.replace("__", "/"): digest_bytes(value.encode()) for name, value in outputs.items()}
    return Outcome(status="ok", reason="exit", exit_code=0, fuel=1, outputs=named)


def test_resolve_and_checker() -> None:
    graph = Graph("g")
    work, check = graph.kernel("work", b"work"), graph.kernel("check", b"check")
    first = graph.task("first", work, args=[1, 0.5, "x"], files={"/in/seed": b"seed"})
    graph.task(
        "second",
        work,
        files={"in/a": first.out("a"), "in/log": first.stdout},
        verify=certificate(check, args=[7], outputs=["stdout", "out/b"]),
    )
    result = graph.plan()
    one = resolve(result.nodes["first"], result.manifest.runtime, {})
    assert one.args == ["1", "0.5", "x"]
    assert one.files == {"in/seed": digest_bytes(b"seed")}
    node = result.nodes["second"]
    two = resolve(node, result.manifest.runtime, {"first": outcome(out__a="A", stdout="L")})
    assert two.files == {"in/a": digest_bytes(b"A"), "in/log": digest_bytes(b"L")}
    with pytest.raises(MissingOutput, match="'first' did not produce 'out/a'"):
        resolve(node, result.manifest.runtime, {"first": outcome(stdout="L")})
    assert isinstance(node.policy, CertificatePolicy)
    certified = outcome(out__b="B", out__unchecked="?", stdout="S").certified(node.policy.outputs)
    checker = checker_unit(two, node.policy, certified, "c0ffee")
    assert checker.env == {"CSCI_CHALLENGE": "c0ffee"}
    assert checker_unit(two, node.policy, certified, "other").key != checker.key
    assert checker.args == ["7"]
    assert checker.kernel == check.digest
    assert set(checker.files) == {"in/a", "in/log", "claim/out/b", "claim/stdout"}


def test_only_certified_outputs_can_be_used() -> None:
    graph = Graph("g")
    work, check = graph.kernel("work", b"work"), graph.kernel("check", b"check")
    claim = graph.task("claim", work, verify=certificate(check, outputs=["out/fold.txt"]))
    graph.task("fine", work, files={"in/fold": claim.out("fold.txt")})
    graph.plan()
    graph.task("planted", work, files={"in/log": claim.stdout})
    with pytest.raises(GraphError, match=r"only certifies out/fold\.txt"):
        graph.plan()


def test_certified_outcomes_drop_everything_unchecked() -> None:
    claimed = outcome(out__a="A", stdout="energy -99", stderr="").certified(["out/a"])
    assert (claimed.fuel, claimed.outputs) == (0, {"out/a": digest_bytes(b"A")})
    assert claimed.certified(["out/a"]) == claimed
    incomplete = outcome(stdout="x").certified(["out/a"])
    assert (incomplete.status, incomplete.reason, set(incomplete.outputs)) == ("failed", "missing_output", {"stdout"})
    failed = Outcome(status="failed", reason="exit", exit_code=1, fuel=1, outputs={"stdout": D})
    assert failed.certified(["stdout"]) == failed


def test_sdk_mistakes_are_explained() -> None:
    graph = Graph("g")
    kernel = graph.kernel("k", b"k")
    task = graph.task("a", kernel, verify=quorum(3))
    with pytest.raises(ValueError, match="already defined"):
        graph.task("a", kernel)
    with pytest.raises(ValueError, match="already defined"):
        graph.kernel("k", b"")
    with pytest.raises(TypeError, match=r"pathlib\.Path or bytes"):
        graph.task("b", kernel, files={"in/x": "some text"})  # type: ignore[dict-item]
    with pytest.raises(ValueError, match="two files for 'in/x'"):
        graph.task("b", kernel, files={"in/x": b"1", "/in/x": b"2"})
    with pytest.raises(ValueError, match="belongs to another graph"):
        graph.task("b", kernel, files={"in/x": Graph("other").blob(b"elsewhere")})
    with pytest.raises(ValueError, match="not in this graph"):
        Graph("other").task("b", kernel, files={"in/x": task.stdout})
    with pytest.raises(ValidationError, match="reserved"):
        graph.task("b", kernel, files={"claim/x": b""})
    with pytest.raises(ValidationError, match="reserved"):
        graph.task("b", kernel, env={"CSCI_CHALLENGE": "predictable"})
    assert graph.manifest().blobs() == {kernel.digest}


def test_arguments_can_come_from_anything_that_has_an_order() -> None:
    graph = Graph("g")
    kernel = graph.kernel("k", b"k")
    graph.task("list", kernel, args=[1, 2.5, "x"])
    graph.task("tuple", kernel, args=(1, 2.5, "x"))
    graph.task("generator", kernel, args=(item for item in (1, 2.5, "x")))  # type: ignore[arg-type]
    graph.task("map", kernel, args=map(str, (1, 2.5, "x")))  # type: ignore[arg-type]
    assert {tuple(node.args) for node in graph.manifest().nodes} == {("1", "2.5", "x")}
    for wrong in ({"a", "b"}, {"a": 1}, b"10"):
        with pytest.raises(TypeError, match=f"must be a list, not {type(wrong).__name__}"):
            graph.task("wrong", kernel, args=wrong)  # type: ignore[arg-type]


def test_shared_blobs() -> None:
    graph = Graph("g")
    kernel, table = graph.kernel("k", b"k"), graph.blob(b"shared")
    for n in range(3):
        graph.task(f"t{n}", kernel, files={"in/table": table})
    assert graph.manifest().blobs() == {kernel.digest, digest_bytes(b"shared")}


def test_manifest_digest_round_trip() -> None:
    graph = Graph("g", title="Title", description="Line\nline", license="CC0-1.0")
    graph.task("a", graph.kernel("k", b"k", source="https://example.org/k.c"), files={"in/x": b"x"})
    original = graph.manifest()
    assert Manifest.from_json(original.to_canonical()) == original
    assert Manifest.from_json(original.to_canonical()).digest == original.digest


FAILED = Outcome(status="failed", reason="exit", exit_code=1, fuel=50, outputs={})


def success(fuel: int) -> Outcome:
    return Outcome(status="ok", reason="exit", exit_code=0, fuel=fuel, outputs={})


@pytest.mark.parametrize(
    ("changes", "outcome", "answers"),
    [
        ({}, success(50), True),
        ({}, FAILED, True),  # the very same unit
        ({"fuel": 51}, success(50), True),
        ({"fuel": 50}, success(50), False),  # who uses up all fuel has failed
        ({"fuel": 1000}, FAILED, False),
        ({"fuel": 99}, success(0), False),  # a certified outcome does not say how much fuel it took
        ({"fuel": 1000}, success(0), True),
        ({"output_bytes": 1001}, success(50), True),
        ({"output_bytes": 999}, success(50), False),  # files in /tmp count as well, and nobody knows about them
        ({"memory_bytes": 2**17}, success(50), False),  # which the kernel could have noticed
    ],
)
def test_a_result_answers_only_what_would_have_had_the_same_result(
    changes: dict[str, int], outcome: Outcome, answers: bool
) -> None:
    limits = Limits(fuel=100, memory_bytes=2**16, output_bytes=1000)
    computed = Unit(runtime="r", kernel=digest_bytes(b"k"), limits=limits)
    needed = computed.model_copy(update={"limits": limits.model_copy(update=changes)})
    assert satisfies(needed, computed, outcome) == answers
    assert not satisfies(needed.model_copy(update={"args": ["other"]}), computed, outcome)
