from __future__ import annotations

import pytest

from csci.model import Unit
from csci.runtime import abi, engine, selftest
from csci.runtime.errors import HostError
from tests.conftest import HELLO, SPIN, make_unit, run_wasm, wat

MEMORY = '(memory (export "memory") 1)'


def test_golden_probe() -> None:
    """The heart of the project: this digest must be the same on every platform CI covers."""
    unit, wasm, files = selftest.probe()
    execution = engine.execute(unit, wasm, files)
    assert execution.outcome.status == "ok", execution.outputs.get("stdout")
    assert execution.outcome.digest == selftest.GOLDEN_PROBE_OUTCOME, execution.outputs["stdout"].decode()


def test_golden_fuel() -> None:
    """The engine's fuel schedule is part of the runtime ABI. If this changes, RUNTIME_ID must change."""
    loop = wat(f"""(module {MEMORY} (func (export "_start") (local i32)
      (loop $l (br_if $l (i32.lt_u (local.tee 0 (i32.add (local.get 0) (i32.const 1))) (i32.const 1000))))))""")
    assert run_wasm(loop).outcome.fuel == GOLDEN_LOOP_FUEL
    copy = wat(f"""(module {MEMORY} (func (export "_start")
      (memory.copy (i32.const 0) (i32.const 1) (i32.const 1000))))""")
    assert run_wasm(copy).outcome.fuel == GOLDEN_COPY_FUEL
    assert run_wasm(HELLO).outcome.fuel == GOLDEN_HELLO_FUEL


GOLDEN_LOOP_FUEL, GOLDEN_COPY_FUEL, GOLDEN_HELLO_FUEL = 7001, 1005, 10021


SEGMENTS = {
    "none": "",
    "dense": '(data (i32.const 2048) "' + "abcd" * 500 + '")',
    "crossing pages": '(data (i32.const 65530) "0123456789ab")',
    "zeros": '(data (i32.const 2048) "' + "\\00" * 3000 + '")',
    "sparse": '(data (i32.const 2048) "a") (data (i32.const 17000000) "b")',
}


@pytest.mark.parametrize("shape", SEGMENTS)
def test_golden_fuel_of_memory_initialisation(shape: str) -> None:
    """The engine once charged for this on macOS and Windows but not on Linux."""
    module = wat(f'(module (memory (export "memory") 300) {SEGMENTS[shape]} (func (export "_start")))')
    assert run_wasm(module).outcome.fuel == GOLDEN_SEGMENT_FUEL[shape]


GOLDEN_SEGMENT_FUEL = {"none": 1, "dense": 2003, "crossing pages": 15, "zeros": 3003, "sparse": 6}


def test_overdrawn_fuel_is_out_of_fuel_even_if_the_guest_finished() -> None:
    body = "(drop (i32.const 0))" * 200
    module = wat(f'(module {MEMORY} (func (export "_start") {body}))')
    enough = run_wasm(module).outcome.fuel
    outcome = run_wasm(module, fuel=enough - 100).outcome
    assert (outcome.status, outcome.reason, outcome.fuel) == ("failed", "out_of_fuel", enough - 100)
    assert run_wasm(module, fuel=enough + 1).outcome.status == "ok"


def test_hello() -> None:
    execution = run_wasm(HELLO)
    assert execution.outcome.status == "ok"
    assert execution.outputs == {"stdout": b"ok", "stderr": b""}


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("unreachable", "trap:unreachable"),
        ("(drop (i32.div_u (i32.const 1) (i32.const 0)))", "trap:integer_division_by_zero"),
        ("(drop (i32.div_s (i32.const 0x80000000) (i32.const -1)))", "trap:integer_overflow"),
        ("(drop (i32.trunc_f64_s (f64.const nan)))", "trap:bad_conversion_to_integer"),
        ("(drop (i32.load (i32.const 65536)))", "trap:memory_out_of_bounds"),
        ("(call_indirect (type $t) (i32.const 0))", "trap:indirect_call_to_null"),
        ("(call_indirect (type $t) (i32.const 9))", "trap:table_out_of_bounds"),
    ],
)
def test_traps_are_reproducible_verdicts(body: str, reason: str) -> None:
    module = wat(f'(module (type $t (func)) (table 1 funcref) {MEMORY} (func (export "_start") {body}))')
    outcome = run_wasm(module).outcome
    assert (outcome.status, outcome.reason, outcome.exit_code, outcome.fuel) == ("failed", reason, None, 0)


def test_out_of_fuel_reports_the_limit() -> None:
    outcome = run_wasm(SPIN, fuel=12345).outcome
    assert (outcome.status, outcome.reason, outcome.fuel) == ("failed", "out_of_fuel", 12345)


def test_host_calls_cost_fuel() -> None:
    """Otherwise a loop of system calls could burn a volunteer's hours on almost no fuel."""
    outcome = run_wasm(HELLO, fuel=abi.HOSTCALL_FUEL).outcome
    assert (outcome.reason, outcome.fuel) == ("out_of_fuel", abi.HOSTCALL_FUEL)


def test_deep_recursion_is_never_a_verdict() -> None:
    module = wat(f'(module {MEMORY} (func $f (export "_start") (call $f)))')
    with pytest.raises(HostError) as caught:
        run_wasm(module)
    assert caught.value.code == "stack_overflow"


@pytest.mark.parametrize(
    ("module", "reason"),
    [
        (b"", "invalid_module"),
        (b"\0asm\x01\0\0\0garbage", "invalid_module"),
        (wat('(module (func (export "_start")))'), "bad_export"),
        (wat(f"(module {MEMORY})"), "bad_export"),
        (wat(f'(module {MEMORY} (func (export "_start") (param i32)))'), "bad_export"),
        (wat(f'(module {MEMORY} (global (export "_start") i32 (i32.const 0)))'), "bad_export"),
        (wat(f'(module (import "env" "x" (func)) {MEMORY} (func (export "_start")))'), "bad_import"),
        (
            wat(f'(module (import "wasi_snapshot_preview1" "nope" (func)) {MEMORY} (func (export "_start")))'),
            "bad_import",
        ),
        (
            wat(f'(module (import "wasi_snapshot_preview1" "fd_write" (func)) {MEMORY} (func (export "_start")))'),
            "bad_import",
        ),
        (wat('(module (memory (export "memory") 100) (func (export "_start")))'), "memory_limit"),
        (wat(f'(module {MEMORY} (table 2000000 funcref) (func (export "_start")))'), "memory_limit"),
        # Features outside the ABI are invalid even though the engine could run them.
        (wat('(module (memory (export "memory") 1 1 shared) (func (export "_start")))'), "invalid_module"),
        (wat('(module (memory (export "memory") i64 1) (func (export "_start")))'), "invalid_module"),
        (wat(f'(module {MEMORY} (func $f (export "_start") (return_call $f)))'), "invalid_module"),
        (wat(f'(module {MEMORY} (memory 1) (func (export "_start")))'), "invalid_module"),
        (
            wat(f"""(module {MEMORY} (func (export "_start") (drop (f32x4.relaxed_madd (v128.const i32x4 0 0 0 0)
            (v128.const i32x4 0 0 0 0) (v128.const i32x4 0 0 0 0)))))"""),
            "invalid_module",
        ),
    ],
)
def test_unusable_modules(module: bytes, reason: str) -> None:
    outcome = run_wasm(module, memory_bytes=10 * 65536).outcome
    assert (outcome.status, outcome.reason, outcome.fuel) == ("failed", reason, 0)


def test_memory_growth_stops_at_the_limit_on_every_machine() -> None:
    module = wat("""(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (func (export "_start") (loop $l (br_if $l (i32.ne (memory.grow (i32.const 1)) (i32.const -1))))
        (call $exit (memory.size))))""")
    assert run_wasm(module, memory_bytes=10 * 65536).outcome.exit_code == 10


def test_nan_bits_are_canonical() -> None:
    module = wat("""(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (func (export "_start") (call $exit (i32.reinterpret_f32 (f32.div (f32.const 0) (f32.const 0))))))""")
    assert run_wasm(module).outcome.exit_code == 0x7FC00000


def test_output_limit_covers_streams_files_and_tmp() -> None:
    outcome = run_wasm(HELLO, output_bytes=1).outcome
    assert (outcome.status, outcome.reason) == ("failed", "output_limit")
    assert run_wasm(HELLO, output_bytes=2).outcome.status == "ok"


def test_writing_through_a_null_pointer_is_a_failure() -> None:
    write = wat(f'(module {MEMORY} (func (export "_start") (i32.store8 (i32.const 1023) (i32.const 1))))')
    outcome = run_wasm(write).outcome
    assert (outcome.status, outcome.reason, outcome.exit_code) == ("failed", "null_write", None)
    beside = wat(f'(module {MEMORY} (func (export "_start") (i32.store8 (i32.const 1024) (i32.const 1))))')
    assert run_wasm(beside).outcome.status == "ok"
    constant = wat(f'(module {MEMORY} (data (i32.const 0) "initial data is fine") (func (export "_start")))')
    assert run_wasm(constant).outcome.status == "ok"


def test_wrong_inputs_are_a_host_error() -> None:
    unit = make_unit(HELLO, files={"in/a": b"right"})
    for wasm, files in [
        (b"other", {"in/a": b"right"}),
        (HELLO, {"in/a": b"wrong"}),
        (HELLO, {}),
        (HELLO, {"in/b": b""}),
    ]:
        with pytest.raises(HostError) as caught:
            engine.execute(unit, wasm, files)
        assert caught.value.code == "mismatch"


def test_foreign_runtime_is_refused() -> None:
    unit = Unit.from_wire({**make_unit(HELLO).to_wire(), "runtime": "csci-wasi-2+wasmtime-99"})
    with pytest.raises(HostError) as caught:
        engine.execute(unit, HELLO, {})
    assert caught.value.code == "unsupported"
