"""Does a process that aborts leave a report behind, and maybe open a window?"""
import ctypes
import subprocess
import sys
import time
from pathlib import Path

from seatbelt import confine

libc = ctypes.CDLL(None)
if len(sys.argv) > 1:
    if "quiet" in sys.argv[1]:
        libc.signal.argtypes = [ctypes.c_int, ctypes.c_void_p]
        libc.signal(6, ctypes.cast(libc._exit, ctypes.c_void_p))
    if "wall" in sys.argv[1]:
        from candidates import profile

        assert confine(profile()) is None
    libc.abort()
place = Path.home() / "Library/Logs/DiagnosticReports"
for kind in ("loud", "quiet", "quiet wall", "loud wall"):
    before = set(place.glob("*"))
    done = subprocess.run([sys.executable, __file__, kind], check=False, capture_output=True, text=True)
    time.sleep(6)
    print(kind, "status", done.returncode, done.stderr[-200:], "new reports", [path.name for path in set(place.glob("*")) - before], flush=True)
