"""Which operations are there, and which of them does (deny default) leave open?"""
import json
import os
import re
import subprocess
import sys

from seatbelt import check, confine, strings

PROFILES = {
    "v1": "(version 1)(deny default)",
    "v1 no-report": "(version 1)(deny default (with no-report))",
    "v1 no-log": "(version 1)(deny default (with no-log))",
    "v2": "(version 2)(deny default)",
    "v3": "(version 3)(deny default)(allow syscall-unix (syscall-number SYS_write SYS_write_nocancel SYS___mac_syscall))",
    "v3 no-report": "(version 3)(deny default (with no-report))",
    "v3 no-log": "(version 3)(deny default (with no-log))",
    "v4": "(version 4)(deny default)",
}

if len(sys.argv) > 1:
    operations = json.loads(sys.argv[2])
    error = confine(PROFILES[sys.argv[1]])
    left = [name for name in operations if check(name) == 0]
    os.write(1, f"{sys.argv[1]}: error={error} left open ({len(left)} of {len(operations)}): {' '.join(left)}\n\n".encode())
    os._exit(0)

names = sorted({text.decode() for text in strings(b"/libsandbox.1.dylib") if re.fullmatch(rb"[a-z][a-z0-9_*-]{2,60}", text)})
operations = [name for name in names if check(name) != -1]
print(len(names), "candidates", len(operations), "operations:", " ".join(operations), "\n")
everything = sorted({text.decode() for text in strings(b"/libsandbox.1.dylib") if re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_?*-]{2,80}", text)})
system = [name for name in everything if name.startswith("SYS_")]
print("SYS", len(system), " ".join(name[4:] for name in system), "\n")
traps = [name for name in everything if name.startswith("MSC_")]
print("MSC", len(traps), " ".join(name[4:] for name in traps), "\n")
mig = [name for name in everything if re.match(r"(mach_|task_|thread_|host_|io_|semaphore_|clock_|processor_|vm_|_mach|_host)", name)]
print("MIG?", len(mig), " ".join(mig), "\n")
for name in PROFILES:
    subprocess.run([sys.executable, __file__, name, json.dumps(operations)], check=False)
