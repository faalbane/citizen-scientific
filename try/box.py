"""Experiment: how far can a Python process on Windows be locked down? Prints a lot."""

from __future__ import annotations

import ctypes
import msvcrt
import os
import struct
import subprocess
import sys
import threading
import time
from ctypes import wintypes as w

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
adv = ctypes.WinDLL("advapi32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = (("Sid", ctypes.c_void_p), ("Attributes", w.DWORD))


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = (("Low", w.DWORD), ("High", w.LONG), ("Attributes", w.DWORD))


class STARTUPINFOW(ctypes.Structure):
    _fields_ = (
        ("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR), ("lpTitle", w.LPWSTR),
        ("dwX", w.DWORD), ("dwY", w.DWORD), ("dwXSize", w.DWORD), ("dwYSize", w.DWORD),
        ("dwXCountChars", w.DWORD), ("dwYCountChars", w.DWORD), ("dwFillAttribute", w.DWORD), ("dwFlags", w.DWORD),
        ("wShowWindow", w.WORD), ("cbReserved2", w.WORD), ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", w.HANDLE), ("hStdOutput", w.HANDLE), ("hStdError", w.HANDLE),
    )  # fmt: skip


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = (("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p))


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = (("hProcess", w.HANDLE), ("hThread", w.HANDLE), ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD))


class BASIC_LIMIT(ctypes.Structure):
    _fields_ = (
        ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", w.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", w.DWORD), ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD),
        ("SchedulingClass", w.DWORD),
    )  # fmt: skip


class EXTENDED_LIMIT(ctypes.Structure):
    _fields_ = (
        ("Basic", BASIC_LIMIT), ("Io", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    )  # fmt: skip


def declare(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype, function.argtypes = result, arguments

    def call(*values):
        returned = function(*values)
        if result is w.BOOL and not returned:
            code = ctypes.get_last_error()
            raise ctypes.WinError(code, f"{name}: {code} {ctypes.FormatError(code)}")
        return returned

    return call


P = ctypes.c_void_p
OpenProcessToken = declare(adv, "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, P)
OpenThreadToken = declare(adv, "OpenThreadToken", w.BOOL, w.HANDLE, w.DWORD, w.BOOL, P)
GetTokenInformation = getattr(adv, "GetTokenInformation")
GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, P, w.DWORD, P]
SetTokenInformation = declare(adv, "SetTokenInformation", w.BOOL, w.HANDLE, ctypes.c_int, P, w.DWORD)
CreateRestrictedToken = declare(
    adv, "CreateRestrictedToken", w.BOOL, w.HANDLE, w.DWORD, w.DWORD, P, w.DWORD, P, w.DWORD, P, P
)
DuplicateTokenEx = declare(adv, "DuplicateTokenEx", w.BOOL, w.HANDLE, w.DWORD, P, ctypes.c_int, ctypes.c_int, P)
SetThreadToken = declare(adv, "SetThreadToken", w.BOOL, P, w.HANDLE)
RevertToSelf = declare(adv, "RevertToSelf", w.BOOL)
CreateProcessAsUserW = declare(
    adv, "CreateProcessAsUserW", w.BOOL, w.HANDLE, w.LPCWSTR, w.LPWSTR, P, P, w.BOOL, w.DWORD, P, w.LPCWSTR, P, P
)
ConvertSidToStringSidW = declare(adv, "ConvertSidToStringSidW", w.BOOL, P, P)
ResumeThread = declare(k32, "ResumeThread", w.DWORD, w.HANDLE)
CloseHandle = declare(k32, "CloseHandle", w.BOOL, w.HANDLE)
CreateJobObjectW = declare(k32, "CreateJobObjectW", w.HANDLE, P, w.LPCWSTR)
SetInformationJobObject = declare(k32, "SetInformationJobObject", w.BOOL, w.HANDLE, ctypes.c_int, P, w.DWORD)
QueryInformationJobObject = declare(k32, "QueryInformationJobObject", w.BOOL, w.HANDLE, ctypes.c_int, P, w.DWORD, P)
AssignProcessToJobObject = declare(k32, "AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)
UpdateProcThreadAttribute = declare(
    k32, "UpdateProcThreadAttribute", w.BOOL, P, w.DWORD, ctypes.c_size_t, P, ctypes.c_size_t, P, P
)
SetProcessMitigationPolicy = declare(k32, "SetProcessMitigationPolicy", w.BOOL, ctypes.c_int, P, ctypes.c_size_t)
WaitForSingleObject = declare(k32, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
GetExitCodeProcess = declare(k32, "GetExitCodeProcess", w.BOOL, w.HANDLE, P)
TerminateProcess = declare(k32, "TerminateProcess", w.BOOL, w.HANDLE, w.UINT)
k32.GetCurrentProcess.restype = w.HANDLE
k32.GetCurrentThread.restype = w.HANDLE
ME, MY_THREAD = k32.GetCurrentProcess(), k32.GetCurrentThread()

TOKEN_USER, TOKEN_GROUPS, TOKEN_PRIVILEGES, TOKEN_TYPE, TOKEN_LEVEL, TOKEN_RESTRICTED, TOKEN_IL = 1, 2, 3, 8, 9, 11, 25
TOKEN_ELEVATION = 20
LOW, UNTRUSTED, MEDIUM = 0x1000, 0, 0x2000


def information(token, kind):
    size = w.DWORD()
    GetTokenInformation(token, kind, None, 0, ctypes.byref(size))
    buffer = ctypes.create_string_buffer(size.value or 1)
    if not GetTokenInformation(token, kind, buffer, size, ctypes.byref(size)):
        code = ctypes.get_last_error()
        raise ctypes.WinError(code, f"GetTokenInformation {kind}: {code}")
    return buffer


def sid_text(sid):
    text = w.LPWSTR()
    ConvertSidToStringSidW(sid, ctypes.byref(text))
    return text.value


def groups(token, kind=TOKEN_GROUPS):
    buffer = information(token, kind)
    count = w.DWORD.from_buffer(buffer).value
    at = ctypes.sizeof(ctypes.c_void_p)
    return buffer, list((SID_AND_ATTRIBUTES * count).from_buffer(buffer, at)) if count else []


def user(token):
    buffer = information(token, TOKEN_USER)
    return buffer, SID_AND_ATTRIBUTES.from_buffer(buffer)


def privileges(token):
    buffer = information(token, TOKEN_PRIVILEGES)
    count = w.DWORD.from_buffer(buffer).value
    return list((LUID_AND_ATTRIBUTES * count).from_buffer(buffer, 4)) if count else []


def sid(authority, *parts):
    return ctypes.create_string_buffer(
        bytes([1, len(parts), 0, 0, 0, 0, 0, authority]) + struct.pack(f"<{len(parts)}I", *parts)
    )


def set_integrity(token, level):
    label = sid(16, level)
    entry = SID_AND_ATTRIBUTES(ctypes.addressof(label), 0x20)
    SetTokenInformation(token, TOKEN_IL, ctypes.byref(entry), ctypes.sizeof(entry) + len(label))


def describe(token, name):
    keep, me = user(token)
    print(f"  token {name}: user {sid_text(me.Sid)} attributes {me.Attributes:#x}")
    buffer, entries = groups(token)
    print("    groups:", " ".join(f"{sid_text(e.Sid)}:{e.Attributes:#x}" for e in entries))
    try:
        buffer, entries = groups(token, TOKEN_RESTRICTED)
        print("    restricting:", " ".join(sid_text(e.Sid) for e in entries))
    except OSError as error:
        print("    restricting:", error)
    print("    privileges:", len(privileges(token)))
    label = information(token, TOKEN_IL)
    print("    integrity:", sid_text(SID_AND_ATTRIBUTES.from_buffer(label).Sid))
    kind = w.DWORD.from_buffer(information(token, TOKEN_TYPE)).value
    level = w.DWORD.from_buffer(information(token, TOKEN_LEVEL)).value if kind == 2 else None
    print("    type:", {1: "primary", 2: "impersonation"}[kind], "level:", level)


def restricted(own, *, deny, drop, restrict, integrity):
    entries = (SID_AND_ATTRIBUTES * max(len(deny), 1))(*((s, 0) for s in deny))
    limits = (SID_AND_ATTRIBUTES * max(len(restrict), 1))(*((s, 0) for s in restrict))
    dropped = (LUID_AND_ATTRIBUTES * max(len(drop), 1))(*drop)
    token = w.HANDLE()
    CreateRestrictedToken(
        own, 0, len(deny), entries if deny else None, len(drop), dropped if drop else None,
        len(restrict), limits if restrict else None, ctypes.byref(token),
    )  # fmt: skip
    if integrity is not None:
        set_integrity(token, integrity)
    return token


def tokens(initial="same access", integrity=LOW, lock="null"):
    own = w.HANDLE()
    OpenProcessToken(ME, 0xF01FF, ctypes.byref(own))
    keep1, me = user(own)
    keep2, entries = groups(own)
    usable = [e.Sid for e in entries if not e.Attributes & 0x20]
    null = sid(0, 0)
    primary = restricted(
        own, deny=[me.Sid, *usable], drop=privileges(own),
        restrict=[ctypes.addressof(null)] if lock == "null" else [], integrity=integrity,
    )  # fmt: skip
    if initial == "same access":
        first = restricted(own, deny=[], drop=[], restrict=[me.Sid, *usable], integrity=integrity)
    else:
        first = restricted(own, deny=[], drop=[], restrict=[], integrity=integrity)
    impersonation = w.HANDLE()
    DuplicateTokenEx(first, 0xF01FF, None, 2, 2, ctypes.byref(impersonation))
    return own, primary, impersonation


u32 = ctypes.WinDLL("user32", use_last_error=True)
CreateWindowStationW = declare(u32, "CreateWindowStationW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, P)
CreateDesktopW = declare(u32, "CreateDesktopW", w.HANDLE, w.LPCWSTR, P, P, w.DWORD, w.DWORD, P)
SetProcessWindowStation = declare(u32, "SetProcessWindowStation", w.BOOL, w.HANDLE)
GetProcessWindowStation = declare(u32, "GetProcessWindowStation", w.HANDLE)
GetUserObjectInformationW = declare(u32, "GetUserObjectInformationW", w.BOOL, w.HANDLE, ctypes.c_int, P, w.DWORD, P)
ConvertSD = declare(
    adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW", w.BOOL, w.LPCWSTR, w.DWORD, P, P
)


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = (("nLength", w.DWORD), ("lpSecurityDescriptor", P), ("bInheritHandle", w.BOOL))


def name_of(handle):
    buffer = ctypes.create_unicode_buffer(300)
    GetUserObjectInformationW(handle, 2, buffer, ctypes.sizeof(buffer), None)
    return buffer.value


_stage = []


def stage(label="S:(ML;;NW;;;LW)"):
    """Somewhere to live without a screen: a window station and a desktop that nobody sees."""
    if not _stage:
        own = w.HANDLE()
        OpenProcessToken(ME, 8, ctypes.byref(own))
        _, me = user(own)
        descriptor = P()
        ConvertSD(f"D:(A;;GA;;;{sid_text(me.Sid)})(A;;GA;;;SY){label}", 1, ctypes.byref(descriptor), None)
        attributes = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), descriptor, False)
        before = GetProcessWindowStation()
        station = CreateWindowStationW(None, 0, 0x02000000, ctypes.byref(attributes))
        if not station:
            raise ctypes.WinError(ctypes.get_last_error(), "CreateWindowStationW")
        SetProcessWindowStation(station)
        try:
            desktop = CreateDesktopW("csci", None, None, 0, 0x10000000, ctypes.byref(attributes))
            if not desktop:
                raise ctypes.WinError(ctypes.get_last_error(), "CreateDesktopW")
        finally:
            SetProcessWindowStation(before)
        _stage.extend([station, desktop, f"{name_of(station)}\\{name_of(desktop)}"])
        print("  stage:", _stage[2])
    return _stage[2]


def job(memory):
    handle = CreateJobObjectW(None, None)
    limits = EXTENDED_LIMIT()
    limits.Basic.LimitFlags = 0x8 | 0x100 | 0x400 | 0x2000
    limits.Basic.ActiveProcessLimit = 1
    limits.ProcessMemoryLimit = memory
    SetInformationJobObject(handle, 9, ctypes.byref(limits), ctypes.sizeof(limits))
    ui = w.DWORD(0xFF)
    SetInformationJobObject(handle, 4, ctypes.byref(ui), 4)
    return handle


def launch(command, *, environment, initial, mitigations=0, child_policy=True, flags=0x8, memory=2**30, integrity=LOW,
           lock="null", job_by_attribute=True, cwd=None, desktop=None):  # fmt: skip
    own, primary, impersonation = tokens(initial, integrity, lock)
    ours, theirs = [], []
    for number in range(3):
        read, write = os.pipe()
        mine, its = (write, read) if number == 0 else (read, write)
        os.set_handle_inheritable(msvcrt.get_osfhandle(its), True)
        ours.append(mine)
        theirs.append(its)
    handles = (w.HANDLE * 3)(*(msvcrt.get_osfhandle(fd) for fd in theirs))
    box = job(memory)
    boxes = (w.HANDLE * 1)(box)
    policy, children = ctypes.c_uint64(mitigations), w.DWORD(1)
    attributes = [(0x20002, handles)]
    if job_by_attribute:
        attributes.append((0x2000D, boxes))
    if mitigations:
        attributes.append((0x20007, policy))
    if child_policy:
        attributes.append((0x2000E, children))
    size = ctypes.c_size_t()
    k32.InitializeProcThreadAttributeList(None, len(attributes), 0, ctypes.byref(size))
    listed = ctypes.create_string_buffer(size.value)
    if not k32.InitializeProcThreadAttributeList(listed, len(attributes), 0, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    for number, value in attributes:
        UpdateProcThreadAttribute(listed, 0, number, ctypes.byref(value), ctypes.sizeof(value), None, None)
    startup = STARTUPINFOEXW()
    startup.StartupInfo.cb = ctypes.sizeof(startup)
    startup.StartupInfo.dwFlags = 0x100
    startup.StartupInfo.lpDesktop = stage() if desktop else None
    startup.StartupInfo.hStdInput, startup.StartupInfo.hStdOutput, startup.StartupInfo.hStdError = handles
    startup.lpAttributeList = ctypes.addressof(listed)
    block = ctypes.create_unicode_buffer("".join(f"{k}={v}\0" for k, v in sorted(environment.items())) + "\0")
    line = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
    made = PROCESS_INFORMATION()
    began = time.perf_counter()
    try:
        CreateProcessAsUserW(
            primary, command[0], line, None, None, True, 0x4 | 0x40 | 0x400 | 0x80000 | flags, block, cwd,
            ctypes.byref(startup), ctypes.byref(made),
        )  # fmt: skip
        if not job_by_attribute:
            AssignProcessToJobObject(box, made.hProcess)
        thread = w.HANDLE(made.hThread)
        SetThreadToken(ctypes.byref(thread), impersonation)
        ResumeThread(made.hThread)
    finally:
        for fd in theirs:
            os.close(fd)
    return made, box, ours, began, (own, primary, impersonation)


def collect(made, box, ours, began, kept, *, send=b"", limit=60):
    out = {1: b"", 2: b""}

    def drain(number):
        with os.fdopen(ours[number], "rb") as stream:
            out[number] = stream.read()

    threads = [threading.Thread(target=drain, args=(n,)) for n in (1, 2)]
    for thread in threads:
        thread.start()
    with os.fdopen(ours[0], "wb") as stream:
        try:
            stream.write(send)
            stream.flush()
            waited = WaitForSingleObject(made.hProcess, limit * 1000)
        except OSError as error:
            print("  cannot write:", error)
            waited = WaitForSingleObject(made.hProcess, limit * 1000)
    if waited:
        print("  TIMEOUT, stopping it")
        TerminateProcess(made.hProcess, 99)
        WaitForSingleObject(made.hProcess, 10_000)
    for thread in threads:
        thread.join(10)
    code = w.DWORD()
    GetExitCodeProcess(made.hProcess, ctypes.byref(code))
    limits = EXTENDED_LIMIT()
    QueryInformationJobObject(box, 9, ctypes.byref(limits), ctypes.sizeof(limits), None)
    print(f"  exit {code.value:#x} after {time.perf_counter() - began:.2f} s, peak {limits.PeakProcessMemoryUsed / 2**20:.1f} MiB")
    return out[1].decode("utf-8", "replace"), out[2].decode("utf-8", "replace")


def minimal_environment():
    names = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432")
    return {name: os.environ[name] for name in names if name in os.environ}


def show(out, err):
    for line in (out.splitlines() or ["(nothing)"]):
        print("   |", line)
    for line in err.splitlines()[-12:]:
        print("   !", line)


def main():
    print(sys.version, sys.executable, sys._base_executable, sys.getwindowsversion())
    own = w.HANDLE()
    OpenProcessToken(ME, 0xF01FF, ctypes.byref(own))
    describe(own, "own")
    _, primary, impersonation = tokens()
    describe(primary, "primary")
    describe(impersonation, "initial")
    environment = minimal_environment()
    if sys.prefix != sys.base_prefix:
        environment["__PYVENV_LAUNCHER__"] = sys.executable
    here = os.path.dirname(os.path.abspath(__file__))
    child = [sys._base_executable, "-I", os.path.join(here, "inside.py")]
    win32k, extension = 1 << 28, 1 << 32
    system = os.path.join(os.environ["SYSTEMROOT"], "System32")
    tests = [
        ("own stage", dict(initial="same access", desktop=True, cwd=system)),
        ("own stage, no wmi", dict(initial="same access", desktop=True, cwd=system)),
        ("own stage, no wmi, again", dict(initial="same access", desktop=True, cwd=system)),
    ]
    for name, options in tests:
        print(f"\n=== {name}")
        try:
            started = launch(child + ["no-wmi"] * ("no wmi" in name), environment=environment, **options)
            show(*collect(*started, send=b"hello"))
        except OSError as error:
            print("  FAILED", error)
        sys.stdout.flush()


if __name__ == "__main__":
    main()
