"""What if this process is in a sandbox already, and how long does it take to put up the wall?"""
import subprocess
import sys
import time

from candidates import profile
from seatbelt import confine

if len(sys.argv) > 1:
    started = time.perf_counter()
    result = confine(profile() if sys.argv[1] == "ours" else "(version 1)(allow default)" if sys.argv[1] == "open" else "(version 9)(nonsense")
    took = time.perf_counter() - started
    import os

    os.write(1, f"{sys.argv[1]}: {result} in {took * 1000:.1f} ms\n".encode())
    os._exit(0)
for kind in ("ours", "ours", "open", "nonsense"):
    subprocess.run([sys.executable, __file__, kind], check=False)
for outer in ("(version 1)(allow default)", "(version 1)(allow default)(deny network*)"):
    for kind in ("ours", "open"):
        print("inside", outer, flush=True)
        subprocess.run(["sandbox-exec", "-p", outer, sys.executable, __file__, kind], check=False)
