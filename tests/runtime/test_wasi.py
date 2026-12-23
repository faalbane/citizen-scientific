from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from csci.kernels import build
from csci.runtime.abi import MAX_CREATED_ENTRIES, MAX_IOVECS, MAX_OPEN_FILES, MAX_OUTPUT_FILES
from csci.runtime.engine import Execution
from csci.runtime.wasi import MODULE, SIGNATURES
from tests.conftest import make_unit, run_wasm, wat


@pytest.fixture(scope="session")
def conformance(tmp_path_factory: pytest.TempPathFactory) -> bytes:
    pytest.importorskip("ziglang")
    output = tmp_path_factory.mktemp("kernels") / "conformance.wasm"
    build([Path(__file__).with_name("conformance.c")], output, ["-Wno-unused-parameter"])
    return output.read_bytes()


def test_file_system_conformance(conformance: bytes) -> None:
    execution = run_wasm(conformance, files={"in/hello.txt": b"hello"})
    assert execution.outputs["stdout"] == b"ok\n"
    assert execution.outcome.status == "ok"
    assert set(execution.outputs) == {"stdout", "stderr"}, "everything the kernel deleted must be gone from its outputs"


def test_unchecked_malloc_is_caught(tmp_path: Path) -> None:
    pytest.importorskip("ziglang")
    output = tmp_path / "kernel.wasm"
    build([Path(__file__).with_name("unchecked_malloc.c")], output, ["-DCSCI_UNCHECKED_ALLOC"])
    enough = run_wasm(output.read_bytes(), memory_bytes=256 * 2**20)
    assert (enough.outcome.status, enough.outputs["stdout"]) == ("ok", b"4950\n")
    too_little = run_wasm(output.read_bytes(), memory_bytes=64 * 2**20)
    assert too_little.outputs["stdout"] != b"4950\n", "this really would have been a wrong answer"
    assert (too_little.outcome.status, too_little.outcome.reason) == ("failed", "null_write")


def test_random_numbers_depend_on_the_work_and_not_on_its_limits() -> None:
    source = wat("""
    (module
      (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 1024) "\\40\\04\\00\\00\\40\\00\\00\\00")
      (func (export "_start")
        (drop (call $random (i32.const 1088) (i32.const 5)))
        (drop (call $random (i32.const 1093) (i32.const 59)))
        (drop (call $write (i32.const 1) (i32.const 1024) (i32.const 1) (i32.const 1032)))))
    """)
    first, again, other = run_wasm(source), run_wasm(source), run_wasm(source, args=["other"])
    assert first == again
    assert len(first.outputs["stdout"]) == 64
    assert first.outputs["stdout"] != other.outputs["stdout"]
    more_generous = run_wasm(source, fuel=10**14, memory_bytes=2**30, output_bytes=2**20)
    assert more_generous.outcome == first.outcome, "raising a limit must not change anybody's science"


CALL_TEMPLATE = """
(module
  (import "wasi_snapshot_preview1" "{name}" (func $call (param {params}) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start") (call $exit (call $call {arguments}))))
"""


def errno_of(name: str, *arguments: tuple[str, int]) -> int | None:
    source = CALL_TEMPLATE.format(
        name=name,
        params=" ".join(kind for kind, _ in arguments),
        arguments=" ".join(f"({kind}.const {value})" for kind, value in arguments),
    )
    outcome = run_wasm(wat(source)).outcome
    assert outcome.reason == "exit", outcome
    return outcome.exit_code


FAR, HUGE = 0xFFFF_FFF0, 0xFFFF_FFFF


@pytest.mark.parametrize(
    ("name", "arguments", "expected"),
    [
        # Pointers outside memory are an error for the guest, never a wild access by the host.
        ("random_get", [("i32", FAR), ("i32", 64)], 21),
        ("random_get", [("i32", 0), ("i32", HUGE)], 21),
        ("args_get", [("i32", FAR), ("i32", 0)], 21),
        ("args_sizes_get", [("i32", 0), ("i32", 65533)], 21),
        ("clock_time_get", [("i32", 0), ("i64", 0), ("i32", 65529)], 21),
        ("clock_time_get", [("i32", 9), ("i64", 0), ("i32", 0)], 28),
        ("fd_write", [("i32", 1), ("i32", FAR), ("i32", 1), ("i32", 0)], 21),
        ("fd_write", [("i32", 1), ("i32", 0), ("i32", HUGE), ("i32", 0)], 28),
        ("fd_write", [("i32", 0), ("i32", 0), ("i32", 0), ("i32", 0)], 8),
        ("fd_write", [("i32", 99), ("i32", 0), ("i32", 0), ("i32", 0)], 8),
        ("fd_read", [("i32", 1), ("i32", 0), ("i32", 0), ("i32", 0)], 8),
        ("fd_readdir", [("i32", 3), ("i32", 0), ("i32", HUGE), ("i64", 0), ("i32", 0)], 21),
        ("fd_readdir", [("i32", 1), ("i32", 0), ("i32", 8), ("i64", 0), ("i32", 0)], 54),
        ("fd_prestat_get", [("i32", 4), ("i32", 0)], 8),
        ("fd_seek", [("i32", 3), ("i64", 0), ("i32", 0), ("i32", 0)], 31),
        ("poll_oneoff", [("i32", 0), ("i32", 0), ("i32", 0), ("i32", 0)], 28),
        ("poll_oneoff", [("i32", FAR), ("i32", 0), ("i32", 1), ("i32", 0)], 21),
        ("poll_oneoff", [("i32", 0), ("i32", 0), ("i32", HUGE), ("i32", 0)], 28),
        ("path_unlink_file", [("i32", 3), ("i32", 0), ("i32", HUGE)], 37),
        ("path_unlink_file", [("i32", 3), ("i32", 0), ("i32", 0)], 44),
        ("path_unlink_file", [("i32", 3), ("i32", 0), ("i32", 4)], 28),  # four NUL bytes
        ("sock_shutdown", [("i32", 1), ("i32", 0)], 57),
        ("proc_raise", [("i32", 9)], 58),
    ],
)
def test_hostile_arguments(name: str, arguments: list[tuple[str, int]], expected: int) -> None:
    assert errno_of(name, *arguments) == expected


# --- what system calls cost, and what they do at the limits ---------------------------------------------


def performing(
    *calls: tuple[str, list[int]],
    data: dict[int, bytes] | None = None,
    pages: int = 4,
    show: tuple[int, int] | None = None,
) -> bytes:
    """A kernel that performs these calls and then writes a piece of its memory to standard output.

    By default that is what the calls returned, four bytes each.
    """
    kinds, results = {"i": "i32", "I": "i64"}, 2048
    imports, body = [], []
    for name in sorted({name for name, _ in calls} | {"fd_write"}):
        params = " ".join(kinds[letter] for letter in SIGNATURES[name])
        imports.append(f'(import "{MODULE}" "{name}" (func ${name} (param {params}) (result i32)))')
    for number, (name, arguments) in enumerate(calls):
        values = [f"({kinds[k]}.const {value})" for k, value in zip(SIGNATURES[name], arguments, strict=True)]
        body.append(f"(i32.store (i32.const {results + 4 * number}) (call ${name} {' '.join(values)}))")
    contents = {1024: struct.pack("<II", *(show or (results, 4 * len(calls)))), **(data or {})}
    segments = [f'(data (i32.const {at}) "{escaped(content)}")' for at, content in contents.items()]
    return wat(f"""(module {" ".join(imports)} (memory (export "memory") {pages}) {" ".join(segments)}
      (func (export "_start") {" ".join(body)}
        (drop (call $fd_write (i32.const 1) (i32.const 1024) (i32.const 1) (i32.const 1032)))))""")


def escaped(data: bytes) -> str:
    return "".join("\\" + format(byte, "02x") for byte in data)


def returned(execution: Execution) -> list[int]:
    stdout = execution.outputs["stdout"]
    return list(struct.unpack(f"<{len(stdout) // 4}I", stdout))


FILE, DIRECTORY, BUFFERS, EVENTS, RESULT = 4096, 4128, 4160, 8192, 60000  # places in the kernel's memory
DATA = {
    FILE: b"tmp/a",
    DIRECTORY: b"in/many",
    BUFFERS: struct.pack("<II", 20000, 30) * 3,
    EVENTS: struct.pack("<QB7xIxxxxQQH6x", 7, 0, 1, 10**6, 0, 0) * 5,
}
CREATE = ("path_open", [3, 0, FILE, 5, 1, 66, 0, 0, RESULT])  # becomes descriptor 4
OPEN_MANY = ("path_open", [3, 0, DIRECTORY, 7, 0, 0, 0, 0, RESULT])
MANY = {f"in/many/{n:03}": b"" for n in range(100)}


@pytest.mark.parametrize(
    ("before", "call", "items", "size"),
    [
        ([], ("sched_yield", []), 0, 0),
        ([], ("args_get", [30000, 40000]), 3, 7 + 6 + 3),
        ([], ("args_sizes_get", [30000, 40000]), 3, 0),
        ([], ("environ_get", [30000, 40000]), 2, 4 + 5),
        ([], ("environ_sizes_get", [30000, 40000]), 2, 0),
        ([], CREATE, 2, 0),
        ([], ("path_filestat_get", [3, 0, DIRECTORY, 7, 30000]), 2, 0),
        ([CREATE], ("fd_write", [4, BUFFERS, 3, RESULT]), 3, 90),
        ([CREATE], ("fd_pwrite", [4, BUFFERS, 2, 1000, RESULT]), 2, 1000 + 60),
        ([CREATE], ("fd_filestat_set_size", [4, 100_000]), 0, 100_000),
        ([CREATE, ("fd_filestat_set_size", [4, 1000])], ("fd_filestat_set_size", [4, 0]), 0, 0),
        ([CREATE, ("fd_write", [4, BUFFERS, 3, RESULT])], ("fd_pread", [4, BUFFERS, 3, 80, RESULT]), 3, 10),
        ([OPEN_MANY], ("fd_readdir", [4, 30000, 30000, 0, RESULT]), 102 + 102, 0),
        ([OPEN_MANY, ("fd_readdir", [4, 30000, 24, 0, RESULT])], ("fd_readdir", [4, 30000, 30000, 99, RESULT]), 3, 0),
        ([], ("poll_oneoff", [EVENTS, 30000, 5, RESULT]), 5, 0),
        ([], ("random_get", [30000, 5000]), 0, 32 * 5000),
    ],
    ids=lambda value: value[0] if isinstance(value, tuple) else "",
)
def test_prices(before: list[tuple[str, list[int]]], call: tuple[str, list[int]], items: int, size: int) -> None:
    """What docs/runtime.md promises. A call that costs less than it takes would let a kernel waste a volunteer's hours."""
    inputs = {"args": ["first", "an"], "env": {"A": "x", "BB": "y"}, "files": MANY}
    without = run_wasm(performing(*before, data=DATA), **inputs)
    execution = run_wasm(performing(*before, call, data=DATA), **inputs)
    assert returned(execution) == [0] * (len(before) + 1)
    instructions = execution.outcome.fuel - without.outcome.fuel - (10_000 + 1_000 * items + size)
    assert 0 < instructions < 20, "what is left are the instructions that make the call, and four bytes of output"


def test_moving_a_directory_costs_more_the_deeper_it_goes() -> None:
    names = {
        FILE: b"tmp/a",
        DIRECTORY: b"tmp/b",
        4200: b"tmp/a/" + b"d/" * 50 + b"b",
        4400: b"tmp/a/" + b"d/" * 49 + b"d",
    }
    nested = [("path_create_directory", [3, 4400, 7 + 2 * n]) for n in range(50)]
    before = [("path_create_directory", [3, FILE, 5]), ("path_create_directory", [3, DIRECTORY, 5]), *nested]
    move = ("path_rename", [3, DIRECTORY, 5, 3, 4200, 107])
    without, execution = run_wasm(performing(*before, data=names)), run_wasm(performing(*before, move, data=names))
    assert returned(execution) == [0] * (len(before) + 1)
    parts, ancestors = 2 + 53, 53
    assert 0 < execution.outcome.fuel - without.outcome.fuel - 10_000 - 1_000 * (parts + ancestors) < 20


def test_growing_a_file_beyond_the_output_limit_is_not_paid_for() -> None:
    """The more helpful of two true answers."""
    execution = run_wasm(performing(CREATE, ("fd_filestat_set_size", [4, 2**62]), data=DATA))
    assert execution.outcome.reason == "output_limit"
    beyond = run_wasm(performing(CREATE, ("fd_pwrite", [4, BUFFERS, 1, 2**62, RESULT]), data=DATA))
    assert beyond.outcome.reason == "output_limit"


def test_the_clock_stops_at_the_end_of_time() -> None:
    longest = struct.pack("<QB7xIxxxxQQH6x", 7, 0, 1, 2**64 - 1, 0, 0)
    sleep = ("poll_oneoff", [EVENTS, 30000, 1, RESULT])
    read = [("clock_time_get", [clock, 0, RESULT + 8 * n]) for n, clock in enumerate((0, 1, 1, 0))]
    kernel = performing(sleep, sleep, *read, data={EVENTS: longest}, show=(RESULT, 32))
    assert struct.unpack("<4Q", run_wasm(kernel).outputs["stdout"]) == (2**64 - 1,) * 4


def test_a_long_random_stream_is_the_documented_one() -> None:
    kernel = performing(("random_get", [10_000, 3]), ("random_get", [10_003, 200_000]), show=(10_000, 200_003))
    seed = make_unit(kernel).random_seed
    blocks = [hashlib.sha256(b"csci:random:v1\n" + seed + struct.pack("<Q", number)).digest() for number in range(6251)]
    assert run_wasm(kernel).outputs["stdout"] == b"".join(blocks)[:200_003]


def test_random_numbers_for_the_whole_memory() -> None:
    kernel = performing(("random_get", [2**20, 299 * 2**20]), pages=300 * 16)
    assert returned(run_wasm(kernel)) == [0]


def test_closed_descriptors_are_used_again_from_the_lowest() -> None:
    results = [("path_open", [3, 0, FILE, 5, 1, 66, 0, 0, RESULT + 4 * n]) for n in range(7)]
    calls = [
        *results[:4],  # 4, 5, 6, 7
        *(("fd_close", [6]), ("fd_close", [4])),
        *results[4:6],  # 4, 6
        ("fd_renumber", [5, 7]),
        results[6],  # 5
    ]
    kernel = performing(*calls, data=DATA, show=(RESULT, 28))
    assert returned(run_wasm(kernel)) == [4, 5, 6, 7, 4, 6, 5]


def test_listings_that_are_kept_open_have_a_limit() -> None:
    """Each remembers what its directory contained. A thousand listings of ten thousand files took 700 MiB."""
    files = {f"in/many/{n:04}": b"" for n in range(1998)}
    calls = []
    for number in range(51):
        calls += [OPEN_MANY, ("fd_readdir", [4 + number, 30000, 24, 0, RESULT])]
    again = [("fd_readdir", [4, 30000, 24, 0, RESULT]), ("fd_close", [4]), ("fd_readdir", [54, 30000, 24, 0, RESULT])]
    codes = returned(run_wasm(performing(*calls, *again, data=DATA), files=files))
    assert codes == [0] * 101 + [48, 0, 0, 0], "50 listings of 2,000 entries, and room for another after one was closed"


def test_names_of_outputs_in_a_very_deep_directory() -> None:
    names = {FILE: b"out/" + b"d/" * 498, 6000: b"out/" + b"d/" * 497 + b"f1", 8000: b"out/" + b"d/" * 498 + b"f1"}
    nested = [("path_create_directory", [3, FILE, 5 + 2 * n]) for n in range(498)]

    def create(path: int, length: int) -> tuple[str, list[int]]:
        return "path_open", [3, 0, path, length, 1, 66, 0, 0, RESULT]

    longest = run_wasm(performing(*nested, create(6000, 1000), data=names))
    assert (longest.outcome.status, max(map(len, longest.outputs))) == ("ok", 1000)
    assert run_wasm(performing(*nested, create(8000, 1002), data=names)).outcome.reason == "output_limit"


def creating(path: bytes, *more: tuple[str, list[int]], show: tuple[int, int] | None = None) -> bytes:
    """A kernel that opens ``path`` for writing, creating it if need be, and then performs ``more``."""
    create = ("path_open", [3, 0, FILE, len(path), 1, 66, 0, 0, RESULT])
    return performing(create, *more, data={FILE: path, BUFFERS: struct.pack("<II", 20000, 30)}, show=show)


def test_files_that_may_not_be_written_are_noted() -> None:
    """A program that ignores the error looks as if it had succeeded. This is how its author finds out."""
    for path in (b"results/table.csv", b"table.csv", b"in/data"):
        execution = run_wasm(creating(path), files={"in/data": b"x"})
        assert returned(execution) != [0]
        assert execution.outcome.status == "ok"
        assert execution.diagnostics.refused_files + execution.diagnostics.missing_files == (path.decode(),)
    for path in (b"out/table.csv", b"tmp/table.csv"):
        execution = run_wasm(creating(path))
        assert returned(execution) == [0]
        assert execution.diagnostics.refused_files + execution.diagnostics.missing_files == ()


@pytest.mark.parametrize("directory", [b"out", b"tmp"])
def test_the_output_limit_covers_files(directory: bytes) -> None:
    """Also those that nobody will ever see: they take the volunteer's memory all the same."""
    kernel = creating(directory + b"/x", ("fd_write", [4, BUFFERS, 1, RESULT]))
    assert run_wasm(kernel, output_bytes=30 + 8).outcome.status == "ok"
    outcome = run_wasm(kernel, output_bytes=29).outcome
    assert (outcome.status, outcome.reason) == ("failed", "output_limit")


def test_the_number_of_output_files_is_limited() -> None:
    """Every one of them is a record at the hub. Files in /tmp are not."""

    def making(directory: bytes, count: int) -> bytes:
        places = {30_000 + 16 * n: directory + b"/%04d" % n for n in range(count)}
        calls = []
        for place in places:
            calls += [("path_open", [3, 0, place, 8, 1, 66, 0, 0, RESULT]), ("fd_close", [4])]
        return performing(*calls, data=places, show=(RESULT, 4))

    most = run_wasm(making(b"out", MAX_OUTPUT_FILES))
    assert (most.outcome.status, len(most.outcome.outputs)) == ("ok", MAX_OUTPUT_FILES + 2)
    assert run_wasm(making(b"out", MAX_OUTPUT_FILES + 1)).outcome.reason == "output_limit"
    assert run_wasm(making(b"tmp", MAX_OUTPUT_FILES + 1)).outcome.status == "ok"


def test_the_number_of_open_files_is_limited() -> None:
    """Whatever the kernel holds open, the volunteer's computer has to remember."""
    path = 30_000  # out of the way of a thousand results
    calls = [("path_open", [3, 0, path, 5, 1, 66, 0, 0, RESULT])] * (MAX_OPEN_FILES + 1)
    codes = returned(run_wasm(performing(*calls, data={path: b"tmp/a"})))
    refused = [n for n, code in enumerate(codes) if code]
    assert refused == list(range(MAX_OPEN_FILES - 4, MAX_OPEN_FILES + 1)), "0 to 3 are open from the beginning"
    assert {codes[n] for n in refused} == {33}


def test_the_number_of_buffers_in_one_call_is_limited() -> None:
    for name in ("fd_write", "fd_read"):
        fd = 1 if name == "fd_write" else 0
        most, more = (run_wasm(performing((name, [fd, 4096, count, 1032]))) for count in (MAX_IOVECS, MAX_IOVECS + 1))
        assert (returned(most)[-1], returned(more)[-1]) == (0, 28)


def test_the_number_of_files_and_directories_ever_created_is_limited() -> None:
    """Also of those that were deleted again: each costs a little memory for as long as somebody holds it open."""
    letters = "".join(
        f"(i32.store8 (i32.const {4100 + n}) (i32.add (i32.const 97) "
        f"(i32.and (i32.shr_u (local.get $n) (i32.const {4 * n})) (i32.const 15))))"
        for n in range(4)
    )
    kernel = wat(f"""(module
      (import "{MODULE}" "path_create_directory" (func $make (param i32 i32 i32) (result i32)))
      (import "{MODULE}" "path_remove_directory" (func $remove (param i32 i32 i32) (result i32)))
      (import "{MODULE}" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1) (data (i32.const 4096) "tmp/aaaa")
      (func (export "_start") (local $n i32) (local $code i32)
        (loop $more {letters}
          (local.set $code (call $make (i32.const 3) (i32.const 4096) (i32.const 8)))
          (drop (call $remove (i32.const 3) (i32.const 4096) (i32.const 8)))
          (local.set $n (i32.add (local.get $n) (i32.const 1)))
          (br_if $more (i32.eqz (local.get $code))))
        (call $exit (local.get $n))))""")
    outcome = run_wasm(kernel, fuel=10**9).outcome  # enough for a few times as many, if they were allowed
    assert outcome.exit_code == MAX_CREATED_ENTRIES + 1, "the first one that was refused"
