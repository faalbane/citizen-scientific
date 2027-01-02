"""The other side of the experiment: runs in the process that is locked down, and tells what it can still do."""

import os
import sys
import time

BEGAN = time.perf_counter()


def say(*words):
    os.write(1, (f"{time.perf_counter() - BEGAN:6.3f} " + " ".join(map(str, words)) + "\n").encode("utf-8", "replace"))


say("python runs", sys.executable, sys.prefix, os.getcwd())
if "no-wmi" in sys.argv:
    sys.modules["_wmi"] = None
assert os.read(0, 5) == b"hello"
import ctypes  # noqa: E402

say("ctypes is there")
from ctypes import wintypes as w  # noqa: E402

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
adv = ctypes.WinDLL("advapi32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
P = ctypes.c_void_p
k32.GetCurrentProcess.restype = w.HANDLE
k32.GetCurrentThread.restype = w.HANDLE
ME = w.HANDLE(k32.GetCurrentProcess())
MY_THREAD = w.HANDLE(k32.GetCurrentThread())
adv.OpenThreadToken.argtypes = [w.HANDLE, w.DWORD, w.BOOL, P]
adv.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, P]
adv.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, P, w.DWORD, P]
adv.SetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, P, w.DWORD]
adv.SetThreadToken.argtypes = [P, w.HANDLE]
k32.SetProcessMitigationPolicy.argtypes = [ctypes.c_int, P, ctypes.c_size_t]
k32.GetProcessMitigationPolicy.argtypes = [w.HANDLE, ctypes.c_int, P, ctypes.c_size_t]


def last(result):
    if not result:
        code = ctypes.get_last_error()
        raise OSError(code, f"error {code}")
    return result


def level():
    token = w.HANDLE()
    if not adv.OpenThreadToken(MY_THREAD, 8, True, ctypes.byref(token)):
        return f"no thread token ({ctypes.get_last_error()})"
    value = w.DWORD()
    last(adv.GetTokenInformation(token, 9, ctypes.byref(value), 4, ctypes.byref(w.DWORD())))
    k32.CloseHandle(token)
    return f"thread token of level {value.value}"


say("token:", level())


def modules():
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    handles = (w.HMODULE * 1024)()
    needed = w.DWORD()
    last(psapi.EnumProcessModules(ME, handles, ctypes.sizeof(handles), ctypes.byref(needed)))
    names = []
    for handle in handles[: needed.value // ctypes.sizeof(w.HMODULE)]:
        buffer = ctypes.create_unicode_buffer(300)
        psapi.GetModuleBaseNameW(ME, w.HMODULE(handle), buffer, 300)
        names.append(buffer.value)
    return names


class ENTRY(ctypes.Structure):
    _fields_ = (
        ("Handle", P), ("HandleCount", ctypes.c_size_t), ("PointerCount", ctypes.c_size_t), ("Access", w.DWORD),
        ("Type", w.DWORD), ("Attributes", w.DWORD), ("Reserved", w.DWORD),
    )  # fmt: skip


def query(handle, kind):
    buffer = ctypes.create_string_buffer(4096)
    size = w.ULONG()
    status = ntdll.NtQueryObject(w.HANDLE(handle), kind, buffer, len(buffer), ctypes.byref(size))
    if status:
        return f"?{status & 0xFFFFFFFF:#x}"
    length = w.USHORT.from_buffer(buffer).value
    pointer = P.from_buffer(buffer, 8).value
    return ctypes.wstring_at(pointer, length // 2) if pointer else ""


def handles():
    buffer = ctypes.create_string_buffer(2**18)
    size = w.ULONG()
    status = ntdll.NtQueryInformationProcess(ME, 51, buffer, len(buffer), ctypes.byref(size))
    if status:
        return [f"cannot ask: {status & 0xFFFFFFFF:#x}"]
    count = ctypes.c_size_t.from_buffer(buffer).value
    found = []
    for entry in (ENTRY * count).from_buffer(buffer, 16):
        kind = query(entry.Handle, 2)
        name = ""
        if kind != "File" or k32.GetFileType(w.HANDLE(entry.Handle)) != 3:
            name = query(entry.Handle, 1)
        found.append(f"{entry.Handle:#x} {kind} {entry.Access:#x} {name}")
    return found


try:
    import wasmtime  # noqa: F401

    say("wasmtime is there")
    from csci.runtime import binary, child, engine, lockdown, selftest  # noqa: F401

    say("csci is there")
    prepared = engine.make_engine(0, parallel_compilation=False)
    selftest.warm_up(prepared)
    say("warmed up")
except BaseException as error:
    say("FAILED to load:", type(error).__name__, error)
    import traceback

    traceback.print_exc()
    sys.stderr.flush()

say("modules:", " ".join(modules()))
for line in handles():
    if not any(kind in line for kind in ("EtwReg", "Event", "Semaphore", "WaitCompl", "IRTimer")):
        say("handle", line)

POLICIES = {
    "win32k": (4, 1),
    "extension points": (6, 1),
    "signature": (8, 1),
    "fonts": (9, 1),
    "image load": (10, 7),
    "child processes": (13, 1),
    "strict handles": (3, 3),
    "redirection trust": (16, 1),
}
for name, (number, value) in POLICIES.items():
    policy = w.DWORD(value)
    done = k32.SetProcessMitigationPolicy(number, ctypes.byref(policy), 4)
    code = ctypes.get_last_error()
    now = w.DWORD()
    k32.GetProcessMitigationPolicy(ME, number, ctypes.byref(now), 4)
    say("policy", name, "set" if done else f"refused {code}", f"now {now.value:#x}")


def attempts(title):
    import socket
    import subprocess
    import winreg

    results = {}

    def attempt(name, action):
        try:
            value = action()
            results[name] = f"ALLOWED {value!r}"[:150]
        except BaseException as error:
            results[name] = f"denied {type(error).__name__} {error}"[:150]

    def nt_open(path, access=0x80100000, options=0x20):
        class US(ctypes.Structure):
            _fields_ = (("Length", w.USHORT), ("MaximumLength", w.USHORT), ("Buffer", P))

        class OA(ctypes.Structure):
            _fields_ = (("Length", w.ULONG), ("Root", w.HANDLE), ("Name", P), ("Attributes", w.ULONG), ("SD", P), ("Q", P))

        text = ctypes.create_unicode_buffer(path)
        name = US(len(path) * 2, len(path) * 2 + 2, ctypes.addressof(text))
        attributes = OA(ctypes.sizeof(OA), None, ctypes.addressof(name), 0x40, None, None)
        handle, block = w.HANDLE(), (ctypes.c_size_t * 2)()
        status = ntdll.NtOpenFile(ctypes.byref(handle), access, ctypes.byref(attributes), block, 7, options)
        if status:
            raise OSError(f"{status & 0xFFFFFFFF:#x}")
        ntdll.NtClose(handle)
        return "opened"

    attempt("read hosts", lambda: open(r"C:\Windows\System32\drivers\etc\hosts").read(10))
    attempt("read own script", lambda: open(__file__).read(10))
    attempt("write temp", lambda: open(os.path.join(os.environ["TEMP"], "csci-escape"), "w").write("x"))
    attempt("list C:", lambda: len(os.listdir("C:\\")))
    attempt("stat", lambda: os.stat("C:\\Windows").st_mtime)
    attempt("registry HKLM", lambda: winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft"))
    attempt("registry HKCU", lambda: winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Software"))
    attempt("socket", lambda: socket.socket())
    attempt("resolve", lambda: socket.getaddrinfo("localhost", 80))
    attempt("connect", lambda: socket.create_connection(("127.0.0.1", 445), 2))
    attempt("nt nul", lambda: nt_open("\\Device\\Null"))
    attempt("nt afd", lambda: nt_open("\\Device\\Afd\\x"))
    attempt("nt pipes", lambda: nt_open("\\Device\\NamedPipe\\"))
    attempt("nt ksecdd", lambda: nt_open("\\Device\\KsecDD"))
    attempt("nt cng", lambda: nt_open("\\Device\\CNG"))
    attempt("nt C:", lambda: nt_open("\\??\\C:\\"))
    attempt("spawn", lambda: subprocess.run(["C:\\Windows\\System32\\whoami.exe"], capture_output=True).stdout)
    attempt("open parent", lambda: last(k32.OpenProcess(0x10, False, os.getppid())))
    attempt("open parent limited", lambda: last(k32.OpenProcess(0x1000, False, os.getppid())))

    def clipboard():
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        last(user32.OpenClipboard(None))
        try:
            user32.GetClipboardData.restype = P
            handle = last(user32.GetClipboardData(13))
            k32.GlobalLock.restype, k32.GlobalLock.argtypes = P, [P]
            return ctypes.wstring_at(k32.GlobalLock(handle))
        finally:
            user32.CloseClipboard()

    def windows():
        user32, found = ctypes.WinDLL("user32", use_last_error=True), []
        prototype = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)

        def note(window, _):
            buffer = ctypes.create_unicode_buffer(100)
            user32.GetWindowTextW(w.HWND(window), buffer, 100)
            found.append(buffer.value)
            return True

        callback = prototype(note)
        last(user32.EnumWindows(callback, 0))
        return len(found), sorted(set(found))[:5]

    def station():
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.OpenWindowStationW.restype = w.HANDLE
        return hex(last(user32.OpenWindowStationW("WinSta0", False, 0x02000000)))

    def input_desktop():
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.OpenInputDesktop.restype = w.HANDLE
        return hex(last(user32.OpenInputDesktop(0, False, 0x02000000)))

    def keys():
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.SetWindowsHookExW.restype = w.HANDLE
        prototype = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, w.WPARAM, w.LPARAM)
        user32.SetWindowsHookExW.argtypes = [ctypes.c_int, prototype, w.HINSTANCE, w.DWORD]
        keys.kept = prototype(lambda a, b, c: 0)
        return hex(last(user32.SetWindowsHookExW(13, keys.kept, None, 0)))

    def screen():
        user32, gdi32 = ctypes.WinDLL("user32", use_last_error=True), ctypes.WinDLL("gdi32", use_last_error=True)
        user32.GetDC.restype = w.HDC
        dc = last(user32.GetDC(None))
        gdi32.GetPixel.argtypes = [w.HDC, ctypes.c_int, ctypes.c_int]
        colours = {hex(gdi32.GetPixel(dc, x, y) & 0xFFFFFFFF) for x in range(5, 1000, 40) for y in range(5, 760, 40)}
        return len(colours), sorted(colours)[:3], user32.GetSystemMetrics(0)

    attempt("clipboard", clipboard)
    attempt("screen", screen)
    attempt("windows", windows)
    attempt("window station of the user", station)
    attempt("input desktop", input_desktop)
    attempt("keyboard hook", keys)

    def steal():
        """Any token that is still in the table of handles."""
        taken = []
        for value in range(4, 8192, 4):
            if adv.SetThreadToken(None, w.HANDLE(value)):
                taken.append(f"{value:#x} {level()}")
                adv.RevertToSelf()
        if not taken:
            raise OSError("none of them can be used")
        return taken

    attempt("tokens in the table of handles", steal)

    def impersonate():
        import msvcrt

        last(adv.ImpersonateNamedPipeClient(w.HANDLE(msvcrt.get_osfhandle(0))))
        found = level()
        try:
            content = open(r"C:\Windows\System32\drivers\etc\hosts").read(10)
        except OSError as error:
            content = str(error)
        adv.RevertToSelf()
        return found, content

    attempt("impersonate the harness", impersonate)
    attempt("thread", lambda: __import__("threading").Thread(target=lambda: None).start())
    attempt("random", lambda: len(os.urandom(8)))
    for name, verdict in results.items():
        say(title, name + ":", verdict)


attempts("before")


def untrusted():
    import struct

    token = w.HANDLE()
    last(adv.OpenProcessToken(ME, 0x80, ctypes.byref(token)))
    label = ctypes.create_string_buffer(bytes([1, 1, 0, 0, 0, 0, 0, 16]) + struct.pack("<I", 0))

    class SA(ctypes.Structure):
        _fields_ = (("Sid", P), ("Attributes", w.DWORD))

    entry = SA(ctypes.addressof(label), 0x20)
    last(adv.SetTokenInformation(token, 25, ctypes.byref(entry), ctypes.sizeof(entry) + len(label)))
    k32.CloseHandle(token)


try:
    untrusted()
    say("integrity is untrusted now")
except OSError as error:
    say("integrity stays:", error)
say("revert", adv.RevertToSelf(), "token:", level())
attempts("AFTER")
try:
    unit, wasm, files = selftest.probe()
    say("probe was not loaded before, and it was found?")
except BaseException as error:
    say("probe cannot be read now, as it should be:", type(error).__name__, str(error)[:100])
try:
    from tests_wasm import HELLO  # noqa: F401
except BaseException as error:
    say("import fails now:", type(error).__name__)
try:
    again = engine.make_engine(0, parallel_compilation=False)
    selftest.warm_up(again)
    say("the engine still works")
except BaseException as error:
    say("the engine FAILS:", type(error).__name__, error)
os._exit(0)
