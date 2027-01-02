import sys, time, ctypes
from pathlib import Path
from csci.runtime import sandbox, lockdown_windows as lw
from csci.runtime.errors import HostError
from tests.conftest import make_unit
start, made = lw.start, []
def noted(*a):
    made.append(start(*a)); return made[-1]
lw.start = noted
def peaks():
    out = []
    for process in made:
        limits = lw._JobLimits()
        lw._kernel32.QueryInformationJobObject(process._job, 9, ctypes.byref(limits), ctypes.sizeof(limits), None)
        out.append(f"{limits.peak_process_memory / 2**20:.0f} of {limits.process_memory / 2**20:.0f} MiB")
    made.clear()
    return out
for name in sys.argv[1:]:
    wasm = Path(name).read_bytes()
    for memory in (64, 256, 1024):
        cache = sandbox.CompileCache(Path(name + f".cache{memory}"))
        for again in range(2):
            unit = make_unit(wasm, memory_bytes=memory * 2**20, fuel=10**11)
            began = time.perf_counter()
            try:
                result = sandbox.run(unit, wasm, {}, wall_seconds=300, cache=cache)
                what = f"{result.execution.outcome.reason} {result.execution.outcome.fuel} {result.execution.outputs['stdout'][:60]!r}"
            except HostError as error:
                what = f"HostError {error}"
            print(f"{Path(name).name} {len(wasm) / 2**20:.1f} MiB, limit {memory} MiB, {'again' if again else 'first'}: {time.perf_counter() - began:.1f} s, {what}, {peaks()}", flush=True)
