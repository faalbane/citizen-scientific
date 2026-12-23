"""Python scripts as kernels.

Tests never download the interpreter. Those that need it are skipped unless CSCI_TEST_PYTHON_WASI_ZIP names a copy of
the download, or an earlier use has left one in the cache.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import zipfile
from collections.abc import Callable
from functools import cache
from itertools import repeat
from pathlib import Path

import httpx
import pytest

from csci import Graph, Limits, quorum
from csci.blobs import BlobStore
from csci.canonical import digest_bytes
from csci.dag import resolve
from csci.model import BlobRef, OutputRef, QuorumPolicy
from csci.python import ARCHIVE_URL, RELEASE_URL, InterpreterError, PythonKernel
from csci.runtime import engine
from csci.runtime.engine import Execution
from tests.conftest import HELLO, shared_engine
from tests.test_local import run

SCRIPT = rb"""
import json, random, sys, time
from pathlib import Path

import helper

seen = {
    "argv": sys.argv,
    "input": Path("/in/name.txt").read_text(),
    "helper": helper.ANSWER,
    "set": list({"alpha", "beta", "gamma", "delta"}),
    "random": random.random(),
    "year": time.gmtime().tm_year,
}
Path("/out/seen.json").write_text(json.dumps(seen))
print("\u03c0 \u2248 3.14")
"""
# The outcome of the task "seen" below. Must be the same on every platform.
GOLDEN_OUTCOME = "sha256:b15cdb3929c81e705954dd9fd0131af98090c8885e9d020eba0a4a7863a71068"

compile_once = cache(engine._compile)


@pytest.fixture
def interpreter(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Make the real interpreter available to PythonKernel, or skip the test."""

    def no_network(*_: object, **__: object) -> None:
        raise httpx.ConnectError("tests do not use the network")

    monkeypatch.setattr(httpx, "stream", no_network)
    if copy := os.environ.get("CSCI_TEST_PYTHON_WASI_ZIP"):
        monkeypatch.setenv("CSCI_PYTHON_WASI_ZIP", copy)
        monkeypatch.setenv("CSCI_CACHE_DIR", str(tmp_path / "cache"))
        return
    try:
        PythonKernel(Graph("probe"))
    except InterpreterError as missing:
        if os.environ.get("CI"):  # nobody would notice that these tests do not run
            raise
        pytest.skip(
            f"no Python interpreter in the cache, and CSCI_TEST_PYTHON_WASI_ZIP does not name a copy: {missing}"
        )


def execute_all(graph: Graph, monkeypatch: pytest.MonkeyPatch) -> dict[str, Execution]:
    """Execute every task in this process, where compiling the interpreter once is enough for all of them."""
    monkeypatch.setattr(engine, "_compile", compile_once)
    plan, blobs = graph.plan(), dict(graph.blobs)
    done: dict[str, Execution] = {}
    for name in plan.order:
        outcomes = {task: execution.outcome for task, execution in done.items()}
        unit = resolve(plan.nodes[name], plan.manifest.runtime, outcomes)
        files = {path: blobs[digest] for path, digest in unit.files.items()}
        done[name] = engine.execute(unit, blobs[unit.kernel], files, engine=shared_engine(unit.limits.memory_bytes))
        blobs |= {digest_bytes(data): data for data in done[name].outputs.values()}
    return done


def write(path: Path, content: bytes) -> Path:
    path.write_bytes(content)
    return path


def add_script(
    python: PythonKernel, name: str, folder: Path, args: tuple[int, str] = (1, "x y"), **limits: int
) -> None:
    python.task(
        name,
        write(folder / "main.py", SCRIPT),
        args=args,
        files={"in/name.txt": b"Ada", "script/helper.py": write(folder / "helper.py", b"ANSWER = 42\n")},
        limits=Limits(**limits),
    )


# --- with the real interpreter --------------------------------------------------------------------------------------


@pytest.mark.usefixtures("interpreter")
def test_a_script_runs_in_the_sandbox(tmp_path: Path) -> None:
    graph = Graph("g")
    add_script(PythonKernel(graph), "seen", tmp_path)
    result = run(graph, tmp_path / "blobs")["seen"]
    assert result.outcome is not None, result.detail
    blobs = BlobStore(tmp_path / "blobs")
    assert blobs.get(result.outcome.outputs["stderr"]) == b""
    assert blobs.get(result.outcome.outputs["stdout"]).decode() == "π ≈ 3.14\n"
    seen = json.loads(blobs.get(result.outcome.outputs["out/seen.json"]))
    assert seen["argv"] == ["/script/main.py", "1", "x y"]
    assert (seen["input"], seen["helper"], seen["year"]) == ("Ada", 42, 2026)
    assert sorted(seen["set"]) == ["alpha", "beta", "delta", "gamma"]
    assert result.outcome.digest == GOLDEN_OUTCOME


@pytest.mark.usefixtures("interpreter")
def test_what_depends_on_the_task(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Changing a limit changes nothing. Other arguments change unseeded random numbers, but never the order of a set."""
    graph = Graph("g")
    python = PythonKernel(graph)
    add_script(python, "one", tmp_path, memory_bytes=64 * 2**20)
    add_script(python, "two", tmp_path, memory_bytes=65 * 2**20)
    add_script(python, "other", tmp_path, args=(2, "x y"))
    done = execute_all(graph, monkeypatch)
    one, two, other = (json.loads(done[name].outputs["out/seen.json"]) for name in ("one", "two", "other"))
    assert one == two
    assert one["set"] == other["set"]
    assert one["random"] != other["random"]


@pytest.mark.usefixtures("interpreter")
def test_failures_say_why(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    graph = Graph("g")
    python = PythonKernel(graph)
    python.task("raise", write(tmp_path / "raise.py", b"raise ValueError('no such luck')"))
    python.task("exit", write(tmp_path / "exit.py", b"import sys\nsys.exit('bad input')"))
    done = execute_all(graph, monkeypatch)
    assert {name: execution.outcome.exit_code for name, execution in done.items()} == {"raise": 1, "exit": 1}
    trace = done["raise"].outputs["stderr"].decode()
    assert 'File "/script/raise.py", line 1' in trace
    assert trace.endswith("ValueError: no such luck\n")
    assert done["exit"].outputs["stderr"] == b"bad input\n"


# --- with a small stand-in for the download -------------------------------------------------------------------------


@pytest.fixture
def archive(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> bytes:
    """Pin a tiny archive instead of the real one, whose "interpreter" just says ok, and start with an empty cache."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as target:
        for name in ("lib/python3.13/", "lib/python3.13/os.py", "lib/python3.13/json/__init__.py", "README"):
            target.writestr(name, "" if name.endswith("/") else name)
        target.writestr("python.wasm", HELLO)
    data = buffer.getvalue()
    monkeypatch.setattr("csci.python.ARCHIVE_DIGEST", digest_bytes(data))
    monkeypatch.setattr("csci.python.ARCHIVE_BYTES", len(data))
    # Computed once and for all: repacking must give the same bytes under every version of Python on every system.
    monkeypatch.setattr(
        "csci.python.STDLIB_DIGEST", "sha256:afd0e8b012182e595804647f45400ddc1290e769b15d62a551dbcfd6571f2351"
    )
    monkeypatch.setenv("CSCI_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("CSCI_PYTHON_WASI_ZIP", raising=False)
    return data


def serve(monkeypatch: pytest.MonkeyPatch, answer: Callable[[httpx.Request], httpx.Response]) -> None:
    """Answer in place of the network. The content has to be a list: bytes would count as received before they are."""
    client = httpx.Client(transport=httpx.MockTransport(answer))
    monkeypatch.setattr(httpx, "stream", client.stream)


def test_the_interpreter_is_downloaded_once(archive: bytes, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    asked = []

    def github(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.host)
        assert request.headers["accept-encoding"] == "identity", "it would not be unpacked"
        if request.url.host == "github.com":
            return httpx.Response(302, headers={"location": "https://assets.example/python.zip"})
        return httpx.Response(200, content=[archive])

    serve(monkeypatch, github)
    for _ in range(2):
        assert PythonKernel(Graph("g")).kernel.digest == digest_bytes(HELLO)
    assert asked == ["github.com", "assets.example"]

    BlobStore(tmp_path / "cache" / "python").path(digest_bytes(archive)).write_bytes(b"damaged")
    assert PythonKernel(Graph("g")).kernel.digest == digest_bytes(HELLO)
    assert len(asked) == 4


def compressed(archive: bytes) -> httpx.Response:
    return httpx.Response(200, headers={"content-encoding": "gzip"}, content=[gzip.compress(archive)])


def unreachable(_: bytes) -> httpx.Response:
    raise httpx.ConnectError("no route to host")


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (lambda archive: httpx.Response(200, content=[archive[:-1]]), "does not match"),
        (lambda archive: httpx.Response(200, content=[archive[:-1] + b"?"]), "does not match"),
        (lambda archive: httpx.Response(200, content=repeat(archive)), "larger than"),  # endless
        (compressed, "does not match"),  # not unpacked, as a few bytes can grow to gigabytes before anybody counts
        (lambda archive: httpx.Response(404), "404"),
        (unreachable, "no route to host"),
    ],
)
def test_bad_downloads_are_refused(
    archive: bytes,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    answer: Callable[[bytes], httpx.Response],
    reason: str,
) -> None:
    serve(monkeypatch, lambda _: answer(archive))
    with pytest.raises(InterpreterError, match=reason) as caught:
        PythonKernel(Graph("g"))
    assert ARCHIVE_URL in str(caught.value)
    assert "CSCI_PYTHON_WASI_ZIP" in str(caught.value), "the message says how to do without the network"
    assert not [path for path in (tmp_path / "cache").rglob("*") if path.is_file()], "nothing is left behind"


def test_a_local_copy_replaces_the_network(archive: bytes, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    serve(monkeypatch, lambda _: pytest.fail("the network was used"))
    copy = tmp_path / "copy.zip"
    monkeypatch.setenv("CSCI_PYTHON_WASI_ZIP", str(copy))
    with pytest.raises(InterpreterError, match=r"copy\.zip.*No such file"):
        PythonKernel(Graph("g"))
    copy.write_bytes(b"some other file")
    with pytest.raises(InterpreterError, match=r"copy\.zip.*does not match"):
        PythonKernel(Graph("g"))
    copy.write_bytes(archive)
    assert PythonKernel(Graph("g")).kernel.digest == digest_bytes(HELLO)
    assert not (tmp_path / "cache").exists(), "it also works where nothing can be written"


def test_a_different_standard_library_is_refused(archive: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    """If some future Python writes zip files differently, that must not quietly change everybody's graphs."""
    serve(monkeypatch, lambda _: httpx.Response(200, content=[archive]))
    monkeypatch.setattr("csci.python.STDLIB_DIGEST", digest_bytes(b"other"))
    with pytest.raises(InterpreterError, match="standard library"):
        PythonKernel(Graph("g"))


def test_a_script_becomes_an_ordinary_task(archive: bytes, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    serve(monkeypatch, lambda _: httpx.Response(200, content=[archive]))
    graph = Graph("g")
    python = PythonKernel(graph)
    first = python.task("first", write(tmp_path / "count.py", b"pass"), args=[1, "x"])
    limits = Limits(fuel=10**9)
    python.task(
        "second",
        tmp_path / "count.py",
        env={"LANG": "C", "PYTHONHASHSEED": "7"},
        files={"in/x": first.stdout},
        limits=limits,
        verify=quorum(3),
    )
    manifest = graph.manifest()
    assert manifest.kernels["python"].source == RELEASE_URL
    one, two = manifest.nodes

    assert one.args == ["/script/count.py", "1", "x"]
    assert one.env == {"PYTHONHOME": "/", "PYTHONHASHSEED": "0"}
    assert one.files.keys() == {"lib/python313.zip", "script/count.py"}
    assert one.files["script/count.py"] == BlobRef(blob=digest_bytes(b"pass"))
    assert (one.limits, one.policy) == (Limits(memory_bytes=2**28), QuorumPolicy())
    library = one.files["lib/python313.zip"]
    assert isinstance(library, BlobRef)
    with zipfile.ZipFile(io.BytesIO(graph.blobs[library.blob])) as stdlib:
        assert stdlib.namelist() == ["json/__init__.py", "os.py"]
        assert stdlib.read("os.py") == b"lib/python3.13/os.py"

    assert two.args == ["/script/count.py"]
    assert two.env == {"PYTHONHOME": "/", "PYTHONHASHSEED": "7", "LANG": "C"}
    assert two.files["in/x"] == OutputRef(node="first", output="stdout")
    assert (two.limits, two.policy) == (limits, quorum(3))

    for taken in ("script/count.py", "/script/count.py", "lib/python313.zip"):
        with pytest.raises(ValueError, match="'third' cannot have files of its own at"):
            python.task("third", tmp_path / "count.py", files={taken: b"something else"})
    with pytest.raises(TypeError, match=r"'third' must be a pathlib\.Path, not str"):
        python.task("third", "count.py")  # type: ignore[arg-type]
