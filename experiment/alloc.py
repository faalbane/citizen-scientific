"""The allocator of the system wants to send messages to the kernel. Which, and can it do without?"""
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiment")]
from csci.runtime import sandbox
from csci.runtime.errors import HostError
from denials import big, go, size
from memory import usage
from seatbelt import strings
from tests.conftest import HELLO, make_unit
from tests.runtime.test_sandbox import expensive_kernel

print("malloc knows", sorted({text.decode() for text in strings(b"/libsystem_malloc.dylib") if re.fullmatch(rb"Malloc[A-Za-z0-9]+", text)}), flush=True)
BOOT = """
import sys
extra, wall = sys.argv[1], sys.argv[2]
sys.path[:0] = sys.argv[3:]
from csci.runtime import lockdown, lockdown_macos, child
text = lockdown_macos.profile().replace("(deny default (with no-report))", "(deny default)") + extra
lockdown_macos.profile = lambda: text
if wall == "no": lockdown.apply = lambda: []
child.main()
"""
importable = [entry for entry in sys.path if entry and Path(entry).is_absolute()]
MESSAGES = "".join(f"(if (defined? 'MSC_{name}) (allow syscall-mach (machtrap-number MSC_{name})))" for name in ("mach_msg_trap", "mach_msg_overwrite_trap", "mach_msg2_trap"))
MIG = """mach_vm_deferred_reclamation_buffer_allocate mach_vm_deferred_reclamation_buffer_flush mach_vm_deferred_reclamation_buffer_resize
mach_vm_copy vm_copy mach_vm_map_external mach_vm_remap_external mach_vm_region mach_vm_region_recurse _mach_make_memory_entry mach_vm_range_create
task_info_from_user thread_policy_set thread_policy thread_info semaphore_create semaphore_destroy""".split()
SOME = "".join(f"(if (defined? '{name}) (allow syscall-mig (kernel-mig-routine {name})))" for name in MIG)
VARIANTS = {
    "no wall, with cache": ("", "no", {"MallocLargeCache": "1"}),
    "no wall": ("", "no", {}),
    "ours, with cache": ("", "yes", {"MallocLargeCache": "1"}),
    "ours": ("", "yes", {}),
    "messages, no mig, cache": (MESSAGES, "yes", {"MallocLargeCache": "1"}),
}
small = expensive_kernel(12_000)
WORK = {
    "big file": (make_unit(big, memory_bytes=size + 2**20, output_bytes=size), big),
    "like go": (make_unit(go, memory_bytes=2**30), go),
    "expensive": (make_unit(small, memory_bytes=2**30), small),
}
original_environment = sandbox._environment
original_footprint = sandbox.footprint
for name, (extra, wall, environment) in VARIANTS.items():
    sandbox._command = lambda extra=extra, wall=wall: [sys.executable, "-I", "-c", BOOT, extra, wall, *importable]
    sandbox._environment = lambda environment=environment: {**original_environment(), **environment}
    started = time.time()
    for what, (unit, kernel) in WORK.items():
        peak = [0]

        def look(pid):
            peak[0] = max(peak[0], original_footprint(pid))
            return 0

        sandbox.footprint = look
        begun = time.monotonic()
        try:
            result = sandbox.run(unit, kernel, {}, wall_seconds=60).execution.outcome.reason
        except HostError as error:
            result = f"{error.code}: {error.message[-200:]}"
        print(f"{name:32} {what:10} {result[:120]} in {time.monotonic() - begun:.1f} s, peak {peak[0] / 2**20:.0f} MiB", flush=True)
    time.sleep(1)
    found = subprocess.run(
        ["log", "show", "--start", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started)), "--info", "--debug", "--style", "compact", "--predicate", 'eventMessage CONTAINS "deny(" AND eventMessage CONTAINS "ython"'],
        capture_output=True, text=True, check=False,
    ).stdout
    counted = {}
    for line in found.splitlines():
        if "deny(" in line and "Python" in line or "python" in line:
            what = line.split("deny(", 1)[-1].split(") ", 1)[-1][:80]
            counted[what] = counted.get(what, 0) + 1
    print("    ", dict(sorted(counted.items(), key=lambda item: -item[1])[:12]), flush=True)

# What the watching costs
import resource

from tests.conftest import SPIN

sandbox.footprint = original_footprint
before, started = resource.getrusage(resource.RUSAGE_SELF), time.monotonic()
try:
    sandbox.run(make_unit(SPIN, fuel=10**15), SPIN, {}, wall_seconds=10)
except HostError as error:
    print(error)
after = resource.getrusage(resource.RUSAGE_SELF)
used = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
print(f"the harness used {used * 1000:.0f} ms of processor time in {time.monotonic() - started:.1f} s of one task")
