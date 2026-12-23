"""Check that this machine computes what every other machine computes."""

from __future__ import annotations

import struct
from functools import cache
from importlib import resources
from typing import Final

import wasmtime

from csci.canonical import digest_bytes
from csci.model import Limits, Unit
from csci.runtime import abi, engine

# Outcome digest of the probe on every conforming machine. If this ever changes, results change, and RUNTIME_ID must
# change with it.
GOLDEN_PROBE_OUTCOME: Final = "sha256:ed7eea9c34bc3463243f0586e9bf4e27e3f4dea7dc8f76a92be8cc786ee56cef"

_WARM_UP_MODULE: Final = """
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open"
    (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "\\10\\04\\00\\00\\02\\00\\00\\00")
  (data (i32.const 1040) "ok")
  (data (i32.const 1056) "in/missing")
  (data (i32.const 1072) "\\00\\00\\00\\00\\00\\00\\10\\00")
  (func (export "_start")
    ;; Some libraries switch the processor to flushing tiny numbers to zero. Refuse to compute like that.
    (if (f64.eq (f64.div (f64.load (i32.const 1072)) (f64.const 2)) (f64.const 0)) (then return))
    (drop (call $write (i32.const 1) (i32.const 1024) (i32.const 1) (i32.const 1032)))
    (drop (call $random (i32.const 1088) (i32.const 8)))
    (drop (call $clock (i32.const 0) (i64.const 0) (i32.const 1088)))
    (drop (call $open (i32.const 3) (i32.const 0) (i32.const 1056) (i32.const 10) (i32.const 0)
      (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 1088)))
    unreachable))
"""


def warm_up(prepared: wasmtime.Engine) -> None:
    """Exercise the engine end to end, so nothing is left to load lazily after privileges are dropped."""
    wasm = bytes(wasmtime.wat2wasm(_WARM_UP_MODULE))
    limits = Limits(fuel=10**6, memory_bytes=abi.WASM_PAGE, output_bytes=1024)
    unit = Unit(runtime=abi.RUNTIME_ID, kernel=digest_bytes(wasm), limits=limits)
    execution = engine.execute(unit, wasm, {}, engine=prepared)
    if execution.outcome.reason != "trap:unreachable" or execution.outputs["stdout"] != b"ok":
        raise RuntimeError(f"runtime warm-up produced {execution.outcome!r}")


@cache
def probe() -> tuple[Unit, bytes, dict[str, bytes]]:
    """The self-test unit: floating point, SIMD, integer, file system, clock and random behaviour in one kernel."""
    wasm = resources.files("csci.runtime").joinpath("probe.wasm").read_bytes()
    data = b"".join(struct.pack("<I", (index * 2654435761) & 0xFFFFFFFF) for index in range(256))
    files = {"in/data.bin": data}
    unit = Unit(
        runtime=abi.RUNTIME_ID,
        kernel=digest_bytes(wasm),
        args=["probe", "1"],
        env={"CSCI_PROBE": "1"},
        files={path: digest_bytes(content) for path, content in files.items()},
        limits=Limits(fuel=10**10, memory_bytes=16 * 2**20, output_bytes=2**20),
    )
    return unit, wasm, files
