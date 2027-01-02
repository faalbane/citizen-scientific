import ctypes, os, sys, platform
from ctypes import wintypes
from csci.runtime import lockdown_windows as lw, sandbox
print(sys.version, platform.machine(), os.environ.get("USERNAME"))
env = sandbox._environment()
LOOK = r"""
import sys
def say(*w): print(*w, flush=True)
import os
def rand(title):
    try: os.urandom(8); say(title, "ok")
    except OSError as e: say(title, e)
rand("first")
import ctypes
from ctypes import wintypes as w
rand("with ctypes")
b = ctypes.WinDLL("bcrypt")
def status(title):
    buf = ctypes.create_string_buffer(8)
    say(title, hex(b.BCryptGenRandom(None, buf, 8, 2) & 0xffffffff))
status("status")
adv, k32 = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32")
k32.GetCurrentThread.restype = w.HANDLE
def token(as_self):
    t = w.HANDLE()
    ok = adv.OpenThreadToken(w.HANDLE(k32.GetCurrentThread()), 0xC, as_self, ctypes.byref(t))
    return bool(ok), ctypes.get_last_error()
say("open own token as process", token(True), "as thread", token(False))
adv.RevertToSelf()
status("after returning it")
"""
def attempt(title, environment, options=("-I",)):
    try:
        p = lw._create([sys.executable, *options, "-c", LOOK], environment, 2**30, as_nobody=True)
    except OSError as error:
        print(title, "-> cannot create:", error, flush=True)
        return
    p.stdin.close()
    out, err = p.stdout.read(), p.stderr.read()
    print("==", title, "->", hex(p.wait(60)), flush=True)
    for line in (out + err).decode(errors="replace").splitlines()[:14]: print("     ", line)
attempt("as it is", env)
attempt("as it is, without hash randomization", {**env, "PYTHONHASHSEED": "0"}, ("-s", "-P"))
nobody, borrowed, who = lw._identities()
def variant(sddl):
    descriptor = ctypes.c_void_p()
    lw._parse_descriptor(sddl, 1, ctypes.byref(descriptor), None)
    attributes = lw._SecurityAttributes(ctypes.sizeof(lw._SecurityAttributes), descriptor, False)
    other = wintypes.HANDLE()
    lw._duplicate_token(borrowed, 0xF, ctypes.byref(attributes), 2, 2, ctypes.byref(other))
    lw._identities = lambda: (nobody, other, who)
for sddl in ("D:NO_ACCESS_CONTROL", "D:NO_ACCESS_CONTROLS:(ML;;NW;;;LW)", "D:(A;;GA;;;WD)S:(ML;;NW;;;LW)"):
    try:
        variant(sddl)
    except OSError as error:
        print(sddl, "cannot:", error); continue
    attempt(sddl, env)
