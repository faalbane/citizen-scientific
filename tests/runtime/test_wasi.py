from __future__ import annotations

from pathlib import Path

import pytest

from csci.kernels import build
from tests.conftest import run_wasm, wat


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
