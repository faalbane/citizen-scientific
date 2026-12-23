"""Sick computers. The only acceptable results are the right digest or an honest host error, never a different digest."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from csci.runtime import selftest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="faults are injected with Linux mechanisms")

ROOT = Path(__file__).parents[2]

# Allocates 300 MiB and says whether it got it. A computer that is short of memory must not turn that into an answer.
GREEDY = """
(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start") (call $exit (i32.eq (memory.grow (i32.const 4800)) (i32.const -1)))))
"""


def python(script: str) -> str:
    completed = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=False, timeout=100, cwd=ROOT
    )
    assert completed.returncode == 0, completed.stderr
    return completed.stdout.strip()


def test_without_copy_on_write_memory() -> None:
    """Refusing memfd_create makes the engine take the path it takes on macOS and Windows."""
    script = """
import ctypes, platform, struct
number = {"x86_64": 319, "aarch64": 279}[platform.machine()]
def op(code, k, t=0, f=0): return struct.pack("<HBBI", code, t, f, k)
program = op(0x20, 0) + op(0x15, number, 0, 1) + op(0x06, 0x00050000 | 38) + op(0x06, 0x7FFF0000)
libc, buffer = ctypes.CDLL(None), ctypes.create_string_buffer(program, len(program))
class Program(ctypes.Structure): _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
filter = Program(len(program) // 8, ctypes.addressof(buffer))
assert libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(22, 2, ctypes.byref(filter), 0, 0) == 0
from csci.runtime import engine, selftest
print(engine.execute(*selftest.probe()).outcome.digest)
"""
    assert python(script) == selftest.GOLDEN_PROBE_OUTCOME


@pytest.mark.parametrize(("limit_mib", "expected"), [(150, "HostError"), (300, "HostError"), (100_000, "exit 0")])
def test_memory_shortage_is_never_visible_to_the_guest(limit_mib: int, expected: str) -> None:
    script = f"""
import resource
from csci.runtime import engine
from csci.runtime.errors import HostError
from tests.conftest import make_unit, wat
module = wat('''{GREEDY}''')
unit = make_unit(module, memory_bytes=512 * 2**20)
prepared = engine.make_engine(unit.limits.memory_bytes)
small = make_unit(module, memory_bytes=2**20)
assert engine.execute(small, module, {{}}).outcome.exit_code == 1  # everything is loaded now
used = int(next(line for line in open("/proc/self/status") if line.startswith("VmData")).split()[1]) * 1024
resource.setrlimit(resource.RLIMIT_DATA, (used + {limit_mib} * 2**20,) * 2)
try:
    print("exit", engine.execute(unit, module, {{}}, engine=prepared).outcome.exit_code)
except HostError as error:
    print("HostError")
"""
    assert python(script) == expected


def test_flush_to_zero_is_noticed() -> None:
    """A library built with -ffast-math changes how the whole thread computes tiny numbers."""
    script = """
import ctypes, mmap, platform
if platform.machine() != "x86_64":
    print("refused"); raise SystemExit
# ldmxcsr with FTZ and DAZ set:  sub rsp,8; mov dword [rsp],0x9fc0; ldmxcsr [rsp]; add rsp,8; ret
code = bytes.fromhex("4883ec08" "c70424c09f0000" "0fae1424" "4883c408" "c3")
page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
page.write(code)
from csci.runtime import engine, selftest
prepared = engine.make_engine(2**20)
selftest.warm_up(prepared)
original = engine._run
def sabotaged(*arguments):
    ctypes.CFUNCTYPE(None)(ctypes.addressof(ctypes.c_char.from_buffer(page)))()
    return original(*arguments)
engine._run = sabotaged
try:
    selftest.warm_up(prepared); print("not noticed")
except RuntimeError:
    print("refused")
"""
    assert python(script) == "refused"


def test_an_error_inside_a_host_call_is_fatal_not_ignored() -> None:
    """ctypes prints and drops exceptions it cannot deliver, and the guest would take that for success."""
    script = """
import sys
from csci.runtime import child
sys.unraisablehook = child._fail_stop
import ctypes
callback = ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 1 / 0)
callback()
print("carried on")
"""
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False, timeout=60)
    assert (completed.returncode, completed.stdout) == (70, "")
