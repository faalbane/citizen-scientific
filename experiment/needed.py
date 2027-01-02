"""Take away one system call after the other, and see what is missed."""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from candidates import MACH, MESSAGES, UNIX, profile
from workload import under

place = Path(tempfile.mkdtemp())


def attempt(name, text, verbose=True):
    file = place / "profile.sb"
    file.write_text(text)
    started = time.monotonic()
    problems = under(file)
    if verbose:
        print(f"{name}: {'WORKS' if not problems else 'FAILS: ' + ' | '.join(problems)[:700]} ({time.monotonic() - started:.1f} s)", flush=True)
    return not problems


from csci.runtime import lockdown_macos

attempt("ours", ";early\n" + lockdown_macos.profile())
attempt("all candidates and messages", profile(mach=MACH + MESSAGES, extra="(allow syscall-mig)"))
attempt("all candidates, engine made late", profile())
if attempt("all candidates, engine made early", ";early\n" + profile()):
    unix, mach = list(UNIX), list(MACH)
    started = time.monotonic()
    for names in (unix, mach):
        for size in (8, 1):
            at = 0
            while at < len(names):
                rest = names[:at] + names[at + size :]
                text = ";early\n" + (profile(unix=rest, mach=mach) if names is unix else profile(unix=unix, mach=rest))
                if attempt("", text, verbose=False):
                    del names[at : at + size]
                else:
                    at += size
                if time.monotonic() - started > float(sys.argv[1]):
                    print("out of time at", names is unix, size, at)
                    break
    print("needed:", " ".join(unix), "|", " ".join(mach))
    for _ in range(3):
        attempt("only what is needed", ";early\n" + profile(unix=unix, mach=mach))
