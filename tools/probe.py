"""Temporary: how fast is this computer?"""
import os, platform, threading, time
from pathlib import Path
import httpx
from csci.canonical import digest_bytes
from csci.model import Limits, Unit
from csci.runtime import sandbox
from csci.runtime.abi import RUNTIME_ID
from csci.worker.platform import platform_name, usable_cores, total_memory

if __name__ == "__main__":
    wasm = (Path(__file__).parents[1] / "examples/primes/kernels/sieve.wasm").read_bytes()
    print(platform_name(), platform.platform(), platform.processor(), "cores", usable_cores(), "memory", total_memory() >> 20, "MiB", flush=True)
    if Path("/proc/cpuinfo").exists():
        print([line for line in Path("/proc/cpuinfo").read_text().splitlines() if "model name" in line][:1])
    for url in ("https://api.ipify.org", "https://api64.ipify.org"):
        try:
            ip = httpx.get(url, timeout=10).text
            print("network", ".".join(ip.split(".")[:3]) if "." in ip else ip[:12])
        except Exception as exc:
            print(url, exc)
    size = 10**9
    def one(k, out):
        lo = 10**13 - (k + 1) * size
        unit = Unit(runtime=RUNTIME_ID, kernel=digest_bytes(wasm), args=[str(lo), str(lo + size)], limits=Limits(fuel=10**13, memory_bytes=150 * 2**20))
        t = time.monotonic()
        got = sandbox.run(unit, wasm, {}, wall_seconds=600)
        out.append((round(time.monotonic() - t, 1), got.execution.outcome.fuel))
    for n in (1, usable_cores(), usable_cores()):
        out = []
        threads = [threading.Thread(target=one, args=(k, out)) for k in range(n)]
        t = time.monotonic()
        [x.start() for x in threads]; [x.join() for x in threads]
        took = time.monotonic() - t
        print(f"{n} at once: {took:.1f} s, {n * size / took / 1e6:.0f} M numbers per second, each {out}", flush=True)
