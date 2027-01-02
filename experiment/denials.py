"""What does the sandbox process try, in all its ordinary work, that the wall refuses?"""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiment")]
from csci.runtime import sandbox
from csci.runtime.errors import HostError
from tests.conftest import HELLO, make_unit, wat
from tests.runtime.test_sandbox import expensive_kernel
from workload import DEEP, GROW, LARGE

BOOT = """
import sys
sys.path[:0] = sys.argv[1:]
from csci.runtime import lockdown_macos, child
text = lockdown_macos.profile().replace("(deny default (with no-report))", "(deny default)")
lockdown_macos.profile = lambda: text
child.main()
"""
importable = [entry for entry in sys.path if entry and Path(entry).is_absolute()]
sandbox._command = lambda: [sys.executable, "-I", "-c", BOOT, *importable]


def run(name, kernel, files=None, **limits):
    started = time.monotonic()
    try:
        result = sandbox.run(make_unit(kernel, files=files or {}, **limits), kernel, files or {}, wall_seconds=100).execution.outcome.reason
    except HostError as error:
        result = f"{error.code}: {error.message[-300:]}"
    print(f"{name}: {result} after {time.monotonic() - started:.1f} s", flush=True)
    time.sleep(1)
    found = subprocess.run(
        ["log", "show", "--last", f"{int(time.monotonic() - started) + 2}s", "--info", "--debug", "--style", "compact", "--predicate", 'eventMessage CONTAINS "deny(" AND eventMessage CONTAINS "ython"'],
        capture_output=True, text=True, check=False,
    ).stdout
    counted = {}
    for line in found.splitlines():
        if "deny(" in line:
            what = line.split("deny(", 1)[1].split(") ", 1)[-1]
            counted[what] = counted.get(what, 0) + 1
    for what, count in sorted(counted.items(), key=lambda item: -item[1])[:25]:
        print("    ", count, what, flush=True)


steps = "".join(
    f"(block (br_if 0 (local.get {n % 200})) (local.set {(n * 7 + 1) % 200} (i32.add (local.get {n * 3 % 200}) (i32.const {n}))))" for n in range(20_000)
)
go = wat(f"""(module (memory (export "memory") 17) (data (i32.const 1024) "{"x" * 2**20}") (func (export "_start") (local {"i32 " * 200}) {steps}))""")
size = 160 * 2**20
big = wat(f"""
(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $transfer (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") {size // 65536 + 2})
  (data (i32.const 2000) "out/dat")
  (func (export "_start")
    (i32.store (i32.const 4000) (i32.const 65536)) (i32.store (i32.const 4004) (i32.const {size}))
    (drop (call $open (i32.const 3) (i32.const 0) (i32.const 2000) (i32.const 7) (i32.const 1) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 3000)))
    (drop (call $transfer (i32.load (i32.const 3000)) (i32.const 4000) (i32.const 1) (i32.const 5000)))))
""")
if __name__ == "__main__":
    run("hello", HELLO)
    run("large", LARGE)
    run("grow", GROW, memory_bytes=200 * 2**20)
    run("deep", DEEP, fuel=10**12)
    run("big file", big, memory_bytes=size + 2**20, output_bytes=size)
    run("like go", go, memory_bytes=2**30)
    small = expensive_kernel(5_000)
    run("expensive", small, memory_bytes=2**30)
