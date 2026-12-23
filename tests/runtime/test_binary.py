"""The little that csci itself reads in a module, and the one thing it changes."""

from __future__ import annotations

import pytest
import wasmtime
from hypothesis import given
from hypothesis import strategies as st

from csci.runtime.binary import room_to_grow, with_fixed_tables
from tests.conftest import HELLO, run_wasm, shared_engine, wat

PAGE = 65536


@pytest.mark.parametrize(
    ("memory", "room"),
    [
        ("(memory 1)", 99),
        ("(memory 100)", 0),
        ("(memory 101)", 0),  # does not even start
        ("(memory 3 5)", 2),
        ("(memory 3 5000)", 97),
        ("(memory 0)", 100),
        ("", 100),
    ],
)
def test_room_to_grow(memory: str, room: int) -> None:
    module = wat(f'(module (type (func)) (func (type 0)) {memory} (table 300 funcref) (export "f" (func 0)))')
    assert room_to_grow(module, 100 * PAGE) == room * PAGE


@given(st.binary(max_size=60))
def test_nonsense_gets_everything_and_never_breaks_anything(junk: bytes) -> None:
    assert 0 <= room_to_grow(HELLO[:8] + junk, 7 * PAGE) <= 7 * PAGE
    assert 0 <= room_to_grow(junk, 7 * PAGE) <= 7 * PAGE


@pytest.mark.parametrize("cut", range(8, len(HELLO)))
def test_a_module_that_ends_too_early(cut: int) -> None:
    assert room_to_grow(HELLO[:cut], 7 * PAGE) in (6 * PAGE, 7 * PAGE)


def grower(*tables: str) -> str:
    """A kernel that tries to add 3 elements and then none to each table, and exits with 0 if that did what it should."""
    attempts = "".join(
        f"""
        (local.set $size (table.size {index}))
        (if (i32.ne (table.grow {index} (ref.null func) (i32.const 3)) (i32.const -1)) (then (call $exit (i32.const 1))))
        (if (i32.ne (table.grow {index} (ref.null func) (i32.const 0)) (local.get $size))
          (then (call $exit (i32.const 2))))
        (if (i32.ne (table.size {index}) (local.get $size)) (then (call $exit (i32.const 3))))"""
        for index in range(len(tables))
    )
    return f"""(module
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (type $nothing (func))
      {" ".join(tables)}
      (memory (export "memory") 1)
      (func $try (local $size i32) {attempts})"""


TABLES = st.lists(
    st.one_of(
        st.integers(0, 300).map(lambda size: f"(table {size} funcref)"),
        st.tuples(st.integers(0, 300), st.integers(0, 70_000)).map(lambda t: f"(table {t[0]} {t[0] + t[1]} funcref)"),
    ),
    min_size=1,
    max_size=4,
)


@given(TABLES)
def test_no_table_ever_grows(tables: list[str]) -> None:
    """Whether it could would depend on the free memory of the computer. Every computer must give the same answer."""
    module = wat(grower(*tables) + '(func (export "_start") (call $try)))')
    fixed = with_fixed_tables(module)
    wasmtime.Module.validate(shared_engine(0), fixed)
    assert with_fixed_tables(fixed) == fixed
    execution = run_wasm(module)
    assert (execution.outcome.reason, execution.outcome.exit_code) == ("exit", 0)


def test_not_even_before_the_kernel_starts() -> None:
    outcome = run_wasm(wat(grower("(table 1 funcref)") + '(start $try) (func (export "_start")))')).outcome
    assert (outcome.reason, outcome.exit_code) == ("exit", 0)


def test_tables_still_work() -> None:
    module = wat("""(module
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (type $code (func (result i32)))
      (table 200 funcref) (table $calls 150 funcref) (elem (table $calls) (i32.const 149) func $seven)
      (memory (export "memory") 1)
      (func $seven (type $code) (i32.const 7))
      (func (export "_start") (call $exit (call_indirect $calls (type $code) (i32.const 149)))))""")
    assert run_wasm(module).outcome.exit_code == 7


def test_references_to_outside_objects_are_not_supported() -> None:
    """For them, the engine reserves the memory limit a second time. That was more than the sandbox may use, on Linux."""
    module = wat("""(module (table 1 externref) (memory (export "memory") 1) (func (export "_start")))""")
    assert run_wasm(module).outcome.reason == "invalid_module"


def module_with(table: bytes) -> bytes:
    """A module that does nothing, with one table of this type, spelled as given."""
    sections = {1: b"\1\x60\0\0", 3: b"\1\0", 4: b"\1" + table, 5: b"\1\0\1", 10: b"\1\2\0\x0b"}
    sections[7] = b"\2\6memory\2\0\6_start\0\0"
    return b"\0asm\1\0\0\0" + b"".join(bytes([n, len(sections[n])]) + sections[n] for n in (1, 3, 4, 5, 7, 10))


def test_other_spellings_of_a_table() -> None:
    """``63 70`` is the long form of ``70``. The second byte was taken for something else, and a valid module was refused."""
    short, long = module_with(b"\x70\0\5"), module_with(b"\x63\x70\0\5")
    assert with_fixed_tables(short) == module_with(b"\x70\1\5\5")
    assert with_fixed_tables(long) == module_with(b"\x63\x70\1\5\5")
    assert with_fixed_tables(module_with(b"\x63\x70\1\5\7")) == module_with(b"\x63\x70\1\5\5")
    assert run_wasm(short).outcome.status == run_wasm(long).outcome.status == "ok"
    too_long = module_with(b"\x70\0\x85\x80\x80\x80\x80\0")  # five, in six bytes. The engine's validator lets it pass
    assert run_wasm(too_long).outcome.reason == "invalid_module"


def test_modules_without_tables_stay_as_they_are() -> None:
    assert with_fixed_tables(HELLO) == HELLO
