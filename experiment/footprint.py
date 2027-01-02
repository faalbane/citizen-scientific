"""How much do tasks take on this system, compared with what is set aside for them?"""
import ctypes
import faulthandler
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiment")]
from csci.canonical import digest_bytes
from csci.runtime import sandbox, selftest
from csci.runtime.errors import HostError
from memory import MIB, usage
from tests.conftest import HELLO, make_unit, wat
from tests.runtime.test_sandbox import expensive_kernel
from workload import GROW, LARGE

faulthandler.dump_traceback_later(150, exit=True)
log = Path(tempfile.mkdtemp()) / "log"
BOOT = """
import sys
log = sys.argv[1]
sys.path[:0] = sys.argv[2:]
import os, json
from csci.runtime import lockdown, child
from memory import virtual, usage
state = {}
def apply():
    state["virtual before"] = virtual()
    state["footprint before"] = usage(os.getpid())["footprint"]
    return []
def limit(cap):
    state["cap"] = cap
leave = os._exit
def note(status):
    state["virtual after"] = virtual()
    state["footprint after"] = usage(os.getpid())["footprint"]
    with open(log, "a") as file:
        file.write(json.dumps(state) + "\\n")
    leave(status)
lockdown.apply, lockdown.limit_memory, child.os._exit = apply, limit, note
child.main()
"""


def look(name, unit, wasm, files, run=None):
    importable = [entry for entry in sys.path if entry and Path(entry).is_absolute()]
    sandbox._command = lambda: [sys.executable, "-I", "-c", BOOT, str(log), *importable]
    log.write_text("")
    peaks = []
    original = subprocess.Popen

    class Watched(original):
        def __init__(self, *args, **options):
            super().__init__(*args, **options)
            peaks.append([0, 0.0])

            def watch():
                mine = peaks[-1]
                while self.returncode is None:
                    now = usage(self.pid)
                    if now and now["footprint"] > mine[0]:
                        mine[0] = now["footprint"]
                    time.sleep(0.002)

            threading.Thread(target=watch, daemon=True).start()

    subprocess.Popen = Watched
    started = time.monotonic()
    try:
        outcome = run() if run else sandbox.run(unit, wasm, files, wall_seconds=100).execution.outcome.reason
    except HostError as error:
        outcome = f"{error.code}: {error.message[:200]}"
    finally:
        subprocess.Popen = original
    print(f"{name}: {outcome} in {time.monotonic() - started:.1f} s, kernel {len(wasm) / MIB:.1f} MiB")
    for peak, line in zip(peaks, log.read_text().splitlines()):
        state = json.loads(line)
        print(
            f"    cap {state['cap'] / MIB:.0f}, footprint {state['footprint before'] / MIB:.0f} before, peak {peak[0] / MIB:.0f}, {state['footprint after'] / MIB:.0f} after;"
            f" virtual {state['virtual before'] / MIB:.0f} before, {(state['virtual after'] - state['virtual before']) / MIB:+.0f} after", flush=True,
        )


look("hello", make_unit(HELLO), HELLO, {})
unit, wasm, files = selftest.probe()
look("probe", unit, wasm, files)
look("large", make_unit(LARGE), LARGE, {})
look("grow", make_unit(GROW, memory_bytes=200 * MIB), GROW, {})
steps = "".join(
    f"(block (br_if 0 (local.get {n % 200})) (local.set {(n * 7 + 1) % 200} (i32.add (local.get {n * 3 % 200}) (i32.const {n}))))" for n in range(20_000)
)
go = wat(f"""(module (memory (export "memory") 17) (data (i32.const 1024) "{"x" * 2**20}") (func (export "_start") (local {"i32 " * 200}) {steps}))""")
look("like go", make_unit(go, memory_bytes=2**30), go, {})
small = expensive_kernel(20_000)
look("expensive, a fifth", make_unit(small), small, {})
files = {"in/data": os.urandom(50 * MIB)}
look("50 MiB of input", make_unit(HELLO, files=files), HELLO, files)
if "--python" in sys.argv:
    from csci import Graph, Limits
    from csci.blobs import BlobStore
    from csci.local import run_graph
    from csci.python import PythonKernel

    place = Path(tempfile.mkdtemp())
    (place / "fill.py").write_text("x = bytearray(200 * 2**20)\nfor i in range(0, len(x), 4096): x[i] = 1\nprint(sum(x))\n")
    graph = Graph("x")
    python = PythonKernel(graph)
    python.task("fill", place / "fill.py", limits=Limits(memory_bytes=2**28))
    store = BlobStore(place / "blobs")
    for data in graph.blobs.values():
        store.put(data)
    look("python", None, bytes(28_920_176), {}, lambda: [(r.state, r.detail, r.message) for r in run_graph(graph.plan(), store, jobs=1).values()])
