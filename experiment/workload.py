"""Everything that the sandbox process does after it has given up its rights, under a given profile."""
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiment")]

from csci.runtime import sandbox, selftest
from csci.runtime.errors import HostError
from tests.conftest import HELLO, SPIN, make_unit, wat

BOOT = """
import sys
sys.path[:0] = sys.argv[2:]
from csci.runtime import lockdown, child
from seatbelt import confine
import os
profile = open(sys.argv[1]).read()
early = profile.startswith(";early")
if early:  # make the engine before the wall is up, because that takes a message to the kernel
    from csci.runtime import binary, engine
    room_of, make = binary.room_to_grow, engine.make_engine
    made = {}
    original_limit = lockdown.limit_memory
    def before(cap):
        import inspect
        frame = inspect.currentframe().f_back
        made["engine"] = make(room_of(frame.f_locals["wasm"], frame.f_locals["unit"].limits.memory_bytes), parallel_compilation=False)
        original_limit(cap)
    lockdown.limit_memory = before
    def later(room, parallel_compilation=True):
        return made.get("engine") or make(room, parallel_compilation=parallel_compilation)
    engine.make_engine = later
def apply():
    error = confine(profile)
    if error:
        raise OSError(error)
    os.getppid()
    return ["seatbelt"]
lockdown.apply = apply
child.main()
"""

DEEP = wat("""(module (memory (export "memory") 1)
  (func $f (param i32) (result i32) (i32.add (call $f (i32.add (local.get 0) (i32.const 1))) (i32.const 1)))
  (func (export "_start") (drop (call $f (i32.const 0)))))""")
GROW = wat("""(module (memory (export "memory") 1) (func (export "_start") (local $i i32)
  (if (i32.eq (memory.grow (i32.const 3000)) (i32.const -1)) (then unreachable))
  (loop $l (i32.store (i32.add (local.get $i) (i32.const 65536)) (i32.const 7))
    (local.set $i (i32.add (local.get $i) (i32.const 4096)))
    (br_if $l (i32.lt_u (local.get $i) (i32.const 190000000))))))""")


def leb(value):
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes([*out, value])


LARGE = HELLO + b"\0" + leb(2**20 + 7) + b"\x06filler" + bytes(2**20)


def under(profile_file, verbose=False):
    importable = [entry for entry in sys.path if entry and Path(entry).is_absolute()]
    sandbox._command = lambda: [sys.executable, "-I", "-c", BOOT, str(profile_file), *importable]
    problems = []
    for name, expected, call in (
        ("probe", "golden", lambda: sandbox.run(*selftest.probe(), wall_seconds=30).execution.outcome.digest == selftest.GOLDEN_PROBE_OUTCOME and "golden"),
        ("large", "exit", lambda: sandbox.run(make_unit(LARGE), LARGE, {}, wall_seconds=30).execution.outcome.reason),
        ("grow", "exit", lambda: sandbox.run(make_unit(GROW, memory_bytes=200 * 2**20), GROW, {}, wall_seconds=30).execution.outcome.reason),
        ("deep", "stack_overflow", lambda: sandbox.run(make_unit(DEEP, fuel=10**12), DEEP, {}, wall_seconds=30).execution.outcome.reason),
        ("fuel", "out_of_fuel", lambda: sandbox.run(make_unit(SPIN, fuel=10**7), SPIN, {}, wall_seconds=30).execution.outcome.reason),
    ):
        started = time.monotonic()
        try:
            got = call()
        except HostError as error:
            got = error.code if error.code != "crashed" else f"crashed: {error.message[-600:]}"
        if verbose:
            print(f"  {name}: {got} after {time.monotonic() - started:.2f} s")
        if got != expected:
            problems.append(f"{name}: {got}")
    return problems
