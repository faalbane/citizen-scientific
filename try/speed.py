"""How long a small task takes, all in all, and what a large kernel needs."""
import statistics, sys, time
from csci.runtime import sandbox
from tests.conftest import HELLO, make_unit
unit = make_unit(HELLO)
first = time.perf_counter(); result = sandbox.run(unit, HELLO, {}, wall_seconds=60); first = time.perf_counter() - first
times = []
for _ in range(15):
    began = time.perf_counter(); result = sandbox.run(unit, HELLO, {}, wall_seconds=60); times.append(time.perf_counter() - began)
print(f"{sys.version.split()[0]} {sys.platform}: first {first:.2f} s, then median {statistics.median(times):.3f} s, worst {max(times):.3f} s, {result.lockdown}")
