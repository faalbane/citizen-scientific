"""What does the sandbox process of csci need? Try profiles, then take away whatever is not missed."""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from workload import under

place = Path(tempfile.mkdtemp())


def attempt(name, profile, verbose=True):
    file = place / "profile.sb"
    file.write_text(profile)
    started = time.monotonic()
    problems = under(file)
    if verbose:
        print(f"{name}: {'WORKS' if not problems else 'FAILS: ' + ' | '.join(problems)[:1500]} ({time.monotonic() - started:.1f} s)", flush=True)
    return not problems


V1, V3 = "(version 1)(deny default)", "(version 3)(deny default)"
NO_MESSAGES = "(deny syscall-mach (machtrap-number MSC_mach_msg_trap MSC_mach_msg_overwrite_trap {two}))"
attempt("nothing", "(version 1)(allow default)")
attempt("v1", V1)
attempt("v1 without code", V1 + "(deny dynamic-code-generation)")
attempt("v1 without mig", V1 + "(deny syscall-mig)")
attempt("v1 without messages", V1 + NO_MESSAGES.format(two="MSC_mach_msg2_trap"))
attempt("v1 without traps", V1 + "(deny syscall-mach)")
attempt("v1 without system calls", V1 + "(deny syscall-unix)")
attempt("v3", V3)
attempt("v3 with code", V3 + "(allow dynamic-code-generation)")
attempt("v3 with code, traps", V3 + "(allow dynamic-code-generation syscall-mach)")
attempt("v3 with code, mig", V3 + "(allow dynamic-code-generation syscall-mig)")
attempt("v3 with code, traps, mig", V3 + "(allow dynamic-code-generation syscall-mach syscall-mig)")
attempt("v3 with code, system calls", V3 + "(allow dynamic-code-generation syscall-unix)")
attempt("v3 with code, traps, mig, system calls", V3 + "(allow dynamic-code-generation syscall-mach syscall-mig syscall-unix)")
attempt("v3 with traps, mig, system calls", V3 + "(allow syscall-mach syscall-mig syscall-unix)")
attempt("v3 with code, traps, system calls", V3 + "(allow dynamic-code-generation syscall-mach syscall-unix)")
attempt("v3 with code, traps, system calls, without messages", V3 + "(allow dynamic-code-generation syscall-mach syscall-unix)" + NO_MESSAGES.format(two="MSC_mach_msg2_trap"))
sys.stdout.flush()
