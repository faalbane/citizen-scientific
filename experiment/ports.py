"""To whom could the sandbox process still talk, because it already has a port?"""
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiment")]
from csci.runtime import sandbox
from csci.runtime.errors import HostError
from tests.conftest import SPIN, make_unit


def compute():
    try:
        sandbox.run(make_unit(SPIN, fuel=10**15), SPIN, {}, wall_seconds=12)
    except HostError as error:
        print(error)


thread = threading.Thread(target=compute)
thread.start()
time.sleep(3)
for process in list(sandbox._running):
    print(subprocess.run(["sudo", "-n", "lsmp", "-p", str(process.pid)], capture_output=True, text=True, check=False, timeout=15).stdout)
    print(subprocess.run(["sudo", "-n", "vmmap", "-summary", str(process.pid)], capture_output=True, text=True, check=False, timeout=25).stdout[-6000:])
thread.join()
