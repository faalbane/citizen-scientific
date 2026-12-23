from __future__ import annotations

from collections.abc import Mapping, Sequence
from functools import cache

import pytest
import wasmtime

from csci.canonical import digest_bytes
from csci.model import Limits, Unit
from csci.runtime import abi, engine


def wat(source: str) -> bytes:
    """Compile WebAssembly text."""
    return bytes(wasmtime.wat2wasm(source))


def make_unit(
    wasm: bytes,
    *,
    args: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
    files: Mapping[str, bytes] | None = None,
    **limits: int,
) -> Unit:
    return Unit(
        runtime=abi.RUNTIME_ID,
        kernel=digest_bytes(wasm),
        args=list(args),
        env=dict(env or {}),
        files={path: digest_bytes(data) for path, data in (files or {}).items()},
        limits=Limits(**limits),
    )


def run_wasm(
    wasm: bytes,
    *,
    args: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
    files: Mapping[str, bytes] | None = None,
    **limits: int,
) -> engine.Execution:
    """Execute in this process, without OS isolation. Fast, for semantics tests."""
    unit = make_unit(wasm, args=args, env=env, files=files, **limits)
    return engine.execute(unit, wasm, files or {}, engine=shared_engine(unit.limits.memory_bytes))


@cache
def shared_engine(memory_bytes: int) -> wasmtime.Engine:
    return engine.make_engine(memory_bytes)


# Prints "ok" and exits 0. Stays clear of the first kilobyte, the null page.
HELLO = wat("""
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "\\10\\04\\00\\00\\02\\00\\00\\00")
  (data (i32.const 1040) "ok")
  (func (export "_start")
    (drop (call $write (i32.const 1) (i32.const 1024) (i32.const 1) (i32.const 1032)))))
""")

# Loops until fuel or patience runs out.
SPIN = wat('(module (memory (export "memory") 1) (func (export "_start") (loop $l (br $l))))')


@pytest.fixture
def hello() -> bytes:
    return HELLO
