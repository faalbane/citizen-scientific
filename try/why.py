import os, sys, platform
from csci.runtime import lockdown_windows as lw, sandbox
print(sys.version, platform.machine(), sys.executable, sys._base_executable, os.environ.get("USERNAME"))
env = sandbox._environment()
plain = {**env}
def attempt(title, command, environment, **options):
    try:
        p = lw._create(command, environment, 2**30, **options)
    except OSError as error:
        print(title, "-> cannot create:", error, flush=True)
        return
    p.stdin.close()
    out, err = p.stdout.read(), p.stderr.read()
    print(title, "->", hex(p.wait(60)), out.decode(errors="replace").strip()[-300:], "|", err.decode(errors="replace").strip()[-600:], flush=True)
for code in ("pass", "import sys; print(sys.executable, sys.prefix)", "import _ctypes", "import ctypes; print('ctypes')", "import encodings.idna, winreg, _socket; print('more')"):
    attempt(f"nobody: {code}", [sys.executable, "-I", "-c", code], env, as_nobody=True)
attempt("user: ctypes", [sys.executable, "-I", "-c", "import ctypes; print('ctypes')"], env, as_nobody=False)
attempt("nobody, no venv", [sys._base_executable, "-I", "-c", "import ctypes; print('ctypes')"], env, as_nobody=True)
attempt("nobody, all variables", [sys.executable, "-I", "-c", "import ctypes; print('ctypes')"], dict(os.environ), as_nobody=True)
print("can be nobody:", lw._can_be_nobody(tuple(env.items())))
