"""``csci run`` and ``csci kernel build``."""

from __future__ import annotations

import os
import signal
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from importlib import metadata
from pathlib import Path

import pytest

from csci import Graph, Limits, certificate, quorum
from csci.blobs import BlobStore
from csci.canonical import digest_bytes
from csci.cli import authoring
from csci.cli.console import Console
from csci.cli.errors import CliError
from csci.cli.outputs import OutputFile, as_text, save, show
from csci.dag import Plan, resolve
from csci.loader import example_path
from csci.local import Check, NodeResult
from csci.model import Outcome
from csci.runtime.engine import Diagnostics
from tests.cli.conftest import GRAPH, Cli, process, read_until, write_graph
from tests.conftest import HELLO

HEADER = """
from pathlib import Path
from csci import Graph, Limits, quorum
HERE = Path(__file__).parent
"""


def test_a_graph_runs_and_its_final_outputs_are_shown(cli: Cli, graph: Path) -> None:
    result = cli("run", graph, "-p", "parts=3")
    assert result.status == 0
    assert result.out.startswith("Saying ok, twice over: 5 tasks, ")
    for number in range(1, 6):
        assert f"[{number}/5] done    " in result.out
    assert "5 tasks done in " in result.out
    assert "total/stdout  (2 bytes)\n  ok\n" in result.out
    assert "part-0/stdout" not in result.out, "only what nothing else depends on is a result"
    assert "stderr" not in result.out, "empty streams are noise"


def test_outputs_can_be_written_to_a_directory(cli: Cli, graph: Path, tmp_path: Path) -> None:
    result = cli("run", graph, "-o", tmp_path / "deep" / "results")
    assert result.status == 0
    assert (tmp_path / "deep" / "results" / "total" / "stdout").read_bytes() == b"ok"
    assert f"Wrote {tmp_path / 'deep' / 'results' / 'total' / 'stdout'}" in result.out
    assert "\n  ok\n" not in result.out


def test_names_that_this_computer_cannot_tell_apart(tmp_path: Path) -> None:
    """For Windows and macOS, J.txt and j.txt are one file. It held the content of one of them, and both were "written"."""
    store = BlobStore(tmp_path / "blobs")
    files = [
        OutputFile("density", name, store.put(name.encode()), len(name))
        for name in ("out/J.txt", "out/j.txt", "stdout")
    ]
    if sys.platform == "linux":
        assert len(save(store, files, tmp_path / "here")) == 3
        (tmp_path / "elsewhere" / "density" / "out").mkdir(parents=True)
        (tmp_path / "elsewhere" / "density" / "out" / "J.txt").symlink_to(
            "j.txt"
        )  # as if they were one file here as well
    with pytest.raises(
        CliError, match=r"cannot store density/out/J.txt under that name: .*J.txt now holds something else"
    ):
        save(store, files, tmp_path / "elsewhere")


def test_results_of_an_earlier_computation_are_not_mixed_up_with_new_ones(
    cli: Cli, graph: Path, tmp_path: Path
) -> None:
    """Whoever sums up all files in the directory gets a wrong answer, and no sign of it."""
    out = tmp_path / "results"
    (out / "chunk-7").mkdir(parents=True)
    (out / "chunk-7" / "stdout").write_text("from another graph")
    (out / "notes").mkdir()
    first, second = cli("run", graph, "-o", out), cli("run", graph, "-o", out)
    for result in (first, second):
        assert result.status == 0
        assert f"Warning: {out} still holds results of an earlier computation: chunk-7." in result.err
    (out / "chunk-7" / "stdout").unlink()
    assert "earlier computation" not in cli("run", graph, "-o", out).err


def test_an_impossible_target_is_noticed_before_anything_is_computed(cli: Cli, graph: Path, tmp_path: Path) -> None:
    (tmp_path / "taken").write_text("")
    result = cli("run", graph, "-o", tmp_path / "taken")
    assert (result.status, result.out) == (2, "")
    assert f"{tmp_path / 'taken'}: " in result.err, "and then what the system says"


def test_a_directory_is_not_a_graph(cli: Cli, graph: Path) -> None:
    result = cli("run", graph.parent)
    assert result.status == 2
    assert f"{graph.parent} is a directory." in result.err
    assert f"such as {graph}" in result.err


def test_only_short_text_is_shown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store = BlobStore(tmp_path)
    contents = {"short": b"fine", "binary": b"\0\1", "long": b"x" * 5000}
    files = [OutputFile(name, "stdout", store.put(data), len(data)) for name, data in contents.items()]
    show(
        Console(), store, [*files, *(OutputFile(f"more-{index}", "stdout", files[0].digest, 4) for index in range(30))]
    )
    shown = capsys.readouterr().out
    assert shown.startswith(
        "short/stdout  (4 bytes)\n  fine\n"
        "binary/stdout  (2 bytes, use -o DIR to save it)\n"
        "long/stdout  (4.9 KiB, use -o DIR to save it)\n"
    )
    assert shown.endswith("\n... and 13 more files; use -o DIR to save them all.\n")


def test_text_is_told_from_other_data() -> None:
    assert as_text("π ≈ 3.14\n\tok\r\n".encode()) == "π ≈ 3.14\n\tok\r\n"
    for data in (b"\xff\xfe", b"a\0b", b"\x1b[2J"):
        assert as_text(data) is None


def test_json_is_all_there_is_on_standard_output(cli: Cli, tmp_path: Path) -> None:
    source = "print('chatter')\n" + GRAPH.replace("quiet.wasm", "crash.wasm")  # so the checker accepts nothing
    path = write_graph(tmp_path, source)
    result = cli("run", path, "--json")
    assert result.status == 1
    document = result.json
    assert document["succeeded"] is False
    states = {task["id"]: task["state"] for task in document["tasks"]}  # type: ignore[attr-defined, index]
    assert states == {"part-0": "done", "part-1": "done", "total": "done", "claim": "failed"}
    assert document["results"] == [
        {"task": "total", "name": "stdout", "digest": digest_bytes(b"ok"), "size": 2, "text": "ok"}
    ]
    assert "chatter" in result.err
    assert "[4/4]" in result.err


def test_failures_are_explained(cli: Cli, tmp_path: Path) -> None:
    source = HEADER + (
        "graph = Graph('g')\n"
        "crash, hello = graph.kernel('crash', HERE / 'crash.wasm'), graph.kernel('hello', HERE / 'hello.wasm')\n"
        "bad = graph.task('bad', crash)\n"
        "graph.task('after', hello, files={'in/x': bad.stdout})\n"
        "graph.task('fine', hello)\n"
    )
    result = cli("run", write_graph(tmp_path, source))
    assert result.status == 1
    assert "failed  bad    crashed: unreachable" in result.out
    assert "skipped after  needs bad" in result.out
    assert "1 task done in " in result.out
    assert ", 1 failed, 1 skipped because of that" in result.out
    assert "fine/stdout" in result.out, "what worked is still shown"


@pytest.mark.parametrize(
    ("source", "arguments", "message"),
    [
        (None, [], "nowhere.py does not exist"),
        ("x = 1", [], "must define a Graph"),
        ("def graph(n: int = 1): return None", ["-p", "m=1"], "has no parameter 'm'; it has: n"),
        ("def graph(n: int = 1): return None", ["-p", "n=x"], "must be a whole number"),
        ("def graph(n: int = 1): return None", ["-p", "n"], "expected name=value"),
        ("def graph(:\n", [], "line 1: invalid syntax"),
        ("import csci\n\nimport nonsense\n", [], "line 3: ModuleNotFoundError: No module named 'nonsense'"),
        ("def graph(n: int = 1):\n    raise ValueError('n must be odd')", [], "line 2: n must be odd"),
        (
            "from pathlib import Path\nfrom csci import Graph\ng = Graph('g')\nk = g.kernel('k', Path('gone.wasm'))\n",
            [],
            "line 4: gone.wasm: No such file or directory",
        ),
        ("from csci import Graph\ng = Graph('g')\nk = g.kernel('k', b'')\ng.task('not ok', k)\n", [], "line 4: id: "),
        (
            "from csci import Graph\ngraph = Graph('not ok')\ngraph.task('a', graph.kernel('k', b''))\n",
            [],
            "name: String should match",
        ),
        ("from csci import Graph\ngraph = Graph('empty')\n", [], "the graph 'empty' has no tasks"),
        (
            "from csci import Graph\ngraph = Graph('g')\nk = graph.kernel('k', b'')\ngraph.task('a', 'k')\n",
            [],
            "the kernel of task 'a' must be what graph.kernel(...) returned, not 'k'",
        ),
        (
            "from csci import Graph\ngraph = Graph('g')\nk = graph.kernel('k', b'')\ngraph.task('a', k, args='10')\n",
            [],
            "the arguments of task 'a' must be a list, not the text '10'",
        ),
        (
            "from csci import Graph\ngraph = Graph('g')\nk = graph.kernel('k', b'')\ngraph.task('a', k, args=[1, None])\n",
            [],
            "an argument of task 'a' must be text or a number, not None",
        ),
        ("def graph(sizes=[1, 2]): pass\n", ["-p", "sizes=3"], "parameter `sizes=[1, 2]` cannot be given with -p"),
        (
            "from csci import Graph, certificate\ngraph = Graph('g')\nk = graph.kernel('k', b'')\n"
            "a = graph.task('a', k, verify=certificate(k, outputs=['stdout']))\n"
            "graph.task('b', k, files={'in/x': a.out('y')})",
            [],
            "the checker there only certifies stdout",
        ),
    ],
)
def test_mistakes_in_a_graph_file_are_pointed_out(
    cli: Cli, tmp_path: Path, source: str | None, arguments: list[str], message: str
) -> None:
    path = tmp_path / ("nowhere.py" if source is None else "graph.py")
    if source is not None:
        path.write_text(source, encoding="utf-8")
    result = cli("run", path, *arguments)
    assert result.status == 2
    assert message in result.err
    assert result.err.count("\n") == 1, "one line, and no traceback"


def test_a_missing_interpreter_is_explained(cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CSCI_PYTHON_WASI_ZIP", str(tmp_path / "gone.zip"))
    result = cli("run", example_path("pi-digits"))
    assert result.status == 2
    assert f"cannot get the Python interpreter from {tmp_path / 'gone.zip'}" in result.err
    assert "set CSCI_PYTHON_WASI_ZIP" in result.err


# --- advice ---------------------------------------------------------------------------------------------


def outcome(fuel: int = 10, output: bytes = b"42") -> Outcome:
    digests = {"stdout": digest_bytes(output), "stderr": digest_bytes(b"")}
    return Outcome(status="ok", reason="exit", exit_code=0, fuel=fuel, outputs=digests)


def results_of(plan: Plan, **about: tuple[Outcome, Diagnostics]) -> dict[str, NodeResult]:
    return {
        node: NodeResult(
            node,
            "done",
            "ok",
            resolve(plan.nodes[node], plan.manifest.runtime, {}),
            result,
            wall_seconds=1.0,
            hints=hints,
            fuel=result.fuel,
        )
        for node, (result, hints) in about.items()
    }


def small_graph(tasks: list[str], **options: object) -> Plan:
    graph = Graph("g")
    kernel = graph.kernel("k", HELLO)
    for task in tasks:
        graph.task(task, kernel, args=[task], **options)  # type: ignore[arg-type]
    return graph.plan()


def test_hints_name_what_is_worth_fixing() -> None:
    plan = small_graph(["a", "b", "c", "d", "e"], limits=Limits(fuel=1000, memory_bytes=2**20))
    calm = (outcome(500), Diagnostics(peak_memory_bytes=8 * 2**20 // 10))
    assert authoring.hints(plan, results_of(plan, **dict.fromkeys("abcde", calm))) == [], "at the threshold is fine"
    busy = Diagnostics(2**20, missing_files=("in/typo.txt",), unused_inputs=("in/data.txt",))
    results = results_of(plan, a=(outcome(501), busy), b=(outcome(900), busy), c=(outcome(700), busy), d=calm, e=calm)
    assert authoring.hints(plan, results) == [
        "a, b, c looked for /in/typo.txt, which does not exist.",
        "a, b, c never opened the input /in/data.txt.",
        "a, b, c used up to 100% of the memory limit. Whatever reaches it fails, so leave more room with "
        "Limits(memory_bytes=...).",
        "b, c, a used up to 90% of the fuel limit. Whatever reaches it fails, so leave more room with Limits(fuel=...).",
    ]


def test_hints_do_not_drown_the_reader() -> None:
    plan = small_graph([f"t{index}" for index in range(50)])
    many = Diagnostics(missing_files=tuple(f"in/{index}" for index in range(20)))
    lines = authoring.hints(plan, results_of(plan, **{task: (outcome(), many) for task in plan.order}))
    assert len(lines) == authoring.MAX_HINTS_OF_A_KIND + 1
    assert lines[0] == "t0, t1, t2 and 47 more looked for /in/0, which does not exist."
    assert lines[-1] == "The same goes for 15 other files."


def test_tasks_without_a_result_and_files_in_the_wrong_place_are_mentioned() -> None:
    """Both look like success: one kernel has nothing to say, the other ignored that it could not write its table."""
    plan = small_graph(["a", "b", "c"])
    nothing, strayed = (outcome(output=b""), Diagnostics()), Diagnostics(refused_files=("results/table.csv",))
    assert authoring.hints(plan, results_of(plan, a=nothing, b=(outcome(), strayed), c=(outcome(), Diagnostics()))) == [
        "a printed nothing and wrote no file to /out, so there is no result.",
        "b tried to write /results/table.csv. Only files in /out and /tmp can be written.",
    ]


def test_checkers_get_hints_as_well() -> None:
    """One that never opens the result accepts everything. Its author has to hear that before anybody computes."""
    graph = Graph("g")
    kernel = graph.kernel("k", HELLO)
    policy = certificate(kernel, outputs=["out/x"], limits=Limits(fuel=100))
    for task in ("a", "b", "c"):
        graph.task(task, kernel, args=[task], verify=policy)
    plan = graph.plan()
    results = results_of(plan, **dict.fromkeys("abc", (outcome(), Diagnostics())))
    careless = Diagnostics(unused_inputs=("claim/out/x", "in/not-needed"))
    results["a"] = replace(results["a"], check=Check(outcome(), careless))
    failed = Outcome(status="failed", reason="trap:unreachable", exit_code=None, fuel=90, outputs=outcome().outputs)
    lost = Diagnostics(missing_files=("result/out/x",), unused_inputs=("claim/out/x",))
    results["b"] = replace(results["b"], state="failed", check=Check(failed, lost))
    results["c"] = replace(results["c"], check=Check(outcome(), Diagnostics()))
    assert authoring.hints(plan, results) == [
        "The checker of a accepted /claim/out/x without opening it. Anybody could make that up.",
        "The checker of b looked for /result/out/x, which does not exist.",
        "The checker of b used 90% of the fuel limit. Whatever reaches it fails, so leave more room with Limits(fuel=...).",
    ]


def test_what_python_always_looks_for_is_not_worth_a_hint() -> None:
    plan = small_graph(["a"])
    routine = (
        "pybuilddir.txt",
        "script/__pycache__/helper.cpython-313.pyc",
        "<string>",
        "<frozen os>",
        "in/pybuilddir.txt.bak",
    )
    assert authoring.hints(plan, results_of(plan, a=(outcome(), Diagnostics(missing_files=routine)))) == [
        "a looked for /in/pybuilddir.txt.bak, which does not exist."
    ]


def test_identical_outputs_of_different_tasks_can_be_guessed() -> None:
    """Usually only the fuel differs. The warning looked at that as well, and so nobody ever saw it."""
    plan = small_graph(["a", "b", "c"], verify=quorum(2))
    nothing = (outcome(), Diagnostics())
    nothing_found_later = (outcome(11), Diagnostics())
    something = (outcome().model_copy(update={"outputs": {"stdout": digest_bytes(b"something")}}), Diagnostics())
    (warning,) = authoring.guessable(plan, results_of(plan, a=nothing, b=something, c=nothing_found_later))
    assert warning.startswith("a, c are different tasks with exactly the same output.")
    assert "checksum" in warning
    plan = small_graph(["a", "b"], verify=quorum(2))
    assert authoring.guessable(plan, results_of(plan, a=nothing, b=something)) == []


def test_equal_tasks_and_checked_results_may_be_identical() -> None:
    graph = Graph("g")
    kernel = graph.kernel("k", HELLO)
    for name in ("a", "b"):
        graph.task(name, kernel, args=["same"])
        graph.task(f"checked-{name}", kernel, args=[name], verify=certificate(kernel, outputs=["stdout"]))
    plan = graph.plan()
    same = (outcome(), Diagnostics())
    assert authoring.guessable(plan, results_of(plan, **dict.fromkeys(plan.order, same))) == []


def test_the_warning_reaches_the_author(cli: Cli, tmp_path: Path) -> None:
    source = HEADER + (
        "graph = Graph('search')\n"
        "k = graph.kernel('hello', HERE / 'hello.wasm')\n"
        "for n in range(2): graph.task(f'range-{n}', k, args=[n])\n"
    )
    result = cli("run", write_graph(tmp_path, source))
    assert result.status == 0
    assert "Warning: range-0, range-1 are different tasks with exactly the same output." in result.err


def test_tasks_side_by_side_fit_into_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(authoring, "usable_cores", lambda: 16)
    monkeypatch.setattr(authoring, "total_memory", lambda: 16 * 2**30)
    small, large = (small_graph(["a"], limits=Limits(memory_bytes=memory)) for memory in (2**20, 4 * 2**30))
    assert authoring._default_jobs(small, lambda _: 2**20) == 16
    assert authoring._default_jobs(large, lambda _: 2**20) == 3
    assert authoring._default_jobs(small, lambda _: 60 * 2**20) == 14, "a large kernel takes memory to compile"
    monkeypatch.setattr(authoring, "total_memory", lambda: 2**30)
    assert authoring._default_jobs(large, lambda _: 2**20) == 1


# --- interruption ---------------------------------------------------------------------------------------


@pytest.mark.slow
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM"])
def test_a_run_can_be_interrupted(tmp_path: Path, name: str) -> None:
    source = HEADER + (
        "from tests.conftest import SPIN\n"
        "graph = Graph('endless')\n"
        "graph.task('spin', graph.kernel('spin', SPIN), limits=Limits(fuel=10**14))\n"
        "print('loaded', flush=True)\n"
    )
    path, scratch = write_graph(tmp_path / "graph", source), tmp_path / "scratch"
    scratch.mkdir()
    environment = {**os.environ, "TMPDIR": str(scratch), "PYTHONPATH": str(Path(__file__).parents[2])}
    with process("run", path, env=environment) as running:
        read_until(running, "endless: 1 task")
        while not list(scratch.glob("csci-run-*/??/*")):
            time.sleep(0.01)
        time.sleep(0.5)  # by now the kernel is stored and its sandbox starts
        running.send_signal(getattr(signal, name))
        rest, _ = running.communicate(timeout=60)
    assert running.returncode == 130
    assert rest == "Interrupted.\n"
    assert list(scratch.iterdir()) == []


# --- csci kernel build ----------------------------------------------------------------------------------


def test_building_a_kernel(cli: Cli, tmp_path: Path) -> None:
    pytest.importorskip("ziglang")
    source, kernel = tmp_path / "answer.c", tmp_path / "out" / "answer.wasm"
    source.write_text('#include <stdio.h>\nint main(void) { int unused; return printf("%d", ANSWER) < 0; }\n')
    result = cli("kernel", "build", source, "-o", kernel, "--", "-DANSWER=42", "-O1")
    assert result.status == 0
    data = kernel.read_bytes()
    assert f"{kernel}  {len(data) / 1024:.1f} KiB  {digest_bytes(data)}\n" == result.out
    assert "unused variable" in result.err, "warnings are worth reading"

    broken = cli("kernel", "build", source, "-o", kernel)
    assert broken.status == 2
    assert "use of undeclared identifier 'ANSWER'" in broken.err


def test_a_missing_compiler_is_explained(cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def version(name: str, find: Callable[[str], str] = metadata.version) -> str:
        if name == "ziglang":
            raise metadata.PackageNotFoundError(name)
        return find(name)

    monkeypatch.setattr(metadata, "version", version)
    result = cli("kernel", "build", tmp_path / "x.c", "-o", tmp_path / "x.wasm")
    assert result.status == 2
    assert "pip install 'citizen-scientific[kernels]'" in result.err
