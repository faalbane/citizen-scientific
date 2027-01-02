"""Windows: a sandbox process that is nobody, and may therefore do nothing.

Windows decides by asking who somebody is. So the harness starts the sandbox process with an identity that no list of
rights knows. Its user and all its groups count only where they are refused something, it has no privileges, not even the
one to pass through directories, and it is restricted to a name that nobody has. Files, registry, devices, network,
processes and services are all out of its reach, because it would have to open something first.

Python could not start like that either. So the first thread borrows the identity of the user, without the right to
change anything, until everything is loaded, and returns it before it looks at the kernel. There is no way to get it back.
Browsers confine web pages in the same way.

Two more things are around the process from its first instant:

* A **job object** limits its memory, also that of the compiler, allows no second process, and ends it together with the
  harness, however the harness ends.
* A **desktop of its own** that nobody sees, because Python loads the libraries for windows whether it needs them or not.
  The user's windows, screen, keyboard and clipboard belong to another one.

If a system does not allow that, the process starts as the user, and :func:`apply` gives up what a process can give up by
itself. It can then change no files and start no programs, but read what the user can read, and reach the network. That is
no second wall, and :func:`apply` says so.
"""

from __future__ import annotations

import contextlib
import ctypes
import math
import msvcrt
import os
import struct
import subprocess
import sys
import threading
import weakref
from collections.abc import Iterator
from ctypes import wintypes
from functools import cache
from typing import IO, Any, Final

assert sys.platform == "win32"

NOBODY: Final = "restricted token"  # the names under which apply() reports what stands
JOB_OBJECT: Final = "job object"
NO_WRITING: Final = "lowest integrity level"

_STARTING_SECONDS: Final = 60.0

_Pointer = ctypes.c_void_p
_Size = ctypes.c_size_t


# --- what is needed from the system ---------------------------------------------------------------------


class _SidAndAttributes(ctypes.Structure):
    _fields_ = (("sid", _Pointer), ("attributes", wintypes.DWORD))


class _Privilege(ctypes.Structure):
    _fields_ = (("low", wintypes.DWORD), ("high", wintypes.LONG), ("attributes", wintypes.DWORD))


class _SecurityAttributes(ctypes.Structure):
    _fields_ = (("size", wintypes.DWORD), ("descriptor", _Pointer), ("inherit", wintypes.BOOL))


class _StartupInfo(ctypes.Structure):
    _fields_ = (
        ("size", wintypes.DWORD),
        ("reserved", wintypes.LPWSTR),
        ("desktop", wintypes.LPWSTR),
        ("title", wintypes.LPWSTR),
        ("geometry", wintypes.DWORD * 7),
        ("flags", wintypes.DWORD),
        ("show_window", wintypes.WORD),
        ("reserved_size", wintypes.WORD),
        ("reserved_bytes", _Pointer),
        ("standard_handles", wintypes.HANDLE * 3),
        ("attributes", _Pointer),
    )


class _ProcessInformation(ctypes.Structure):
    _fields_ = (
        ("process", wintypes.HANDLE),
        ("thread", wintypes.HANDLE),
        ("process_id", wintypes.DWORD),
        ("thread_id", wintypes.DWORD),
    )


class _JobLimits(ctypes.Structure):
    _fields_ = (
        ("process_time", ctypes.c_int64),
        ("job_time", ctypes.c_int64),
        ("flags", wintypes.DWORD),
        ("minimum_working_set", _Size),
        ("maximum_working_set", _Size),
        ("active_processes", wintypes.DWORD),
        ("affinity", _Size),
        ("priority_class", wintypes.DWORD),
        ("scheduling_class", wintypes.DWORD),
        ("io", ctypes.c_uint64 * 6),
        ("process_memory", _Size),
        ("job_memory", _Size),
        ("peak_process_memory", _Size),
        ("peak_job_memory", _Size),
    )


class _HandleEntry(ctypes.Structure):
    _fields_ = (
        ("handle", _Pointer),
        ("handle_count", _Size),
        ("pointer_count", _Size),
        ("access", wintypes.DWORD),
        ("type_index", wintypes.DWORD),
        ("attributes", wintypes.DWORD),
        ("reserved", wintypes.DWORD),
    )


_kernel32: Final = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32: Final = ctypes.WinDLL("advapi32", use_last_error=True)
_user32: Final = ctypes.WinDLL("user32", use_last_error=True)
_ntdll: Final = ctypes.WinDLL("ntdll")


def _raise_if_refused(result: Any, function: Any, _: Any) -> Any:
    if not result:
        code = ctypes.get_last_error()
        raise ctypes.WinError(code, f"{function.__name__}: {ctypes.FormatError(code).strip()}")
    return result


def _declare(library: ctypes.WinDLL, name: str, *arguments: Any, result: Any = wintypes.BOOL) -> Any:
    """A function of the system that raises OSError when it returns nothing."""
    function = getattr(library, name)
    function.argtypes, function.restype, function.errcheck = arguments, result, _raise_if_refused
    return function


_HANDLE, _DWORD, _BOOL, _LPCWSTR = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR

_close_handle = _declare(_kernel32, "CloseHandle", _HANDLE)
_create_job = _declare(_kernel32, "CreateJobObjectW", _Pointer, _LPCWSTR, result=_HANDLE)
_set_job = _declare(_kernel32, "SetInformationJobObject", _HANDLE, ctypes.c_int, _Pointer, _DWORD)
_is_in_job = _declare(_kernel32, "IsProcessInJob", _HANDLE, _HANDLE, _Pointer)
_end_job = _declare(_kernel32, "TerminateJobObject", _HANDLE, wintypes.UINT)
_resume = _declare(_kernel32, "ResumeThread", _HANDLE, result=_DWORD)
_exit_code = _declare(_kernel32, "GetExitCodeProcess", _HANDLE, _Pointer)
_set_attribute = _declare(
    _kernel32, "UpdateProcThreadAttribute", _Pointer, _DWORD, _Size, _Pointer, _Size, _Pointer, _Pointer
)
_START: Final = (_LPCWSTR, wintypes.LPWSTR, _Pointer, _Pointer, _BOOL, _DWORD, _Pointer, _LPCWSTR, _Pointer, _Pointer)
_create_process = _declare(_kernel32, "CreateProcessW", *_START)
_create_process_as = _declare(_advapi32, "CreateProcessAsUserW", _HANDLE, *_START)
_set_policy = _declare(_kernel32, "SetProcessMitigationPolicy", ctypes.c_int, _Pointer, _Size)

_open_process_token = _declare(_advapi32, "OpenProcessToken", _HANDLE, _DWORD, _Pointer)
_query_token = _declare(_advapi32, "GetTokenInformation", _HANDLE, ctypes.c_int, _Pointer, _DWORD, _Pointer)
_change_token = _declare(_advapi32, "SetTokenInformation", _HANDLE, ctypes.c_int, _Pointer, _DWORD)
_restrict_token = _declare(
    *(_advapi32, "CreateRestrictedToken", _HANDLE, _DWORD),
    *(_DWORD, _Pointer, _DWORD, _Pointer, _DWORD, _Pointer, _Pointer),
)
_duplicate_token = _declare(
    _advapi32, "DuplicateTokenEx", _HANDLE, _DWORD, _Pointer, ctypes.c_int, ctypes.c_int, _Pointer
)
_change_privileges = _declare(_advapi32, "AdjustTokenPrivileges", _HANDLE, _BOOL, _Pointer, _DWORD, _Pointer, _Pointer)
_lend_token = _declare(_advapi32, "SetThreadToken", _Pointer, _HANDLE)
_return_token = _declare(_advapi32, "RevertToSelf")
_sid_as_text = _declare(_advapi32, "ConvertSidToStringSidW", _Pointer, _Pointer)
_parse_descriptor = _declare(
    *(_advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorW"), _LPCWSTR, _DWORD, _Pointer, _Pointer
)

_create_station = _declare(_user32, "CreateWindowStationW", _LPCWSTR, _DWORD, _DWORD, _Pointer, result=wintypes.HANDLE)
_enter_station = _declare(_user32, "SetProcessWindowStation", _HANDLE)
_current_station = _declare(_user32, "GetProcessWindowStation", result=_HANDLE)
_create_desktop = _declare(
    _user32, "CreateDesktopW", _LPCWSTR, _Pointer, _Pointer, _DWORD, _DWORD, _Pointer, result=_HANDLE
)
_describe_object = _declare(_user32, "GetUserObjectInformationW", _HANDLE, ctypes.c_int, _Pointer, _DWORD, _Pointer)
_rights_of_object = _declare(_user32, "GetUserObjectSecurity", _HANDLE, _Pointer, _Pointer, _DWORD, _Pointer)

_kernel32.WaitForSingleObject.argtypes = (_HANDLE, _DWORD)
_kernel32.WaitForSingleObject.restype = _DWORD
_kernel32.InitializeProcThreadAttributeList.argtypes = (_Pointer, _DWORD, _DWORD, _Pointer)
_kernel32.CreateFileW.argtypes = (_LPCWSTR, _DWORD, _DWORD, _Pointer, _DWORD, _DWORD, _HANDLE)
_kernel32.CreateFileW.restype = _HANDLE
_kernel32.LocalFree.argtypes = (_Pointer,)
_kernel32.QueryInformationJobObject.argtypes = (_HANDLE, ctypes.c_int, _Pointer, _DWORD, _Pointer)
_advapi32.IsTokenRestricted.argtypes = (_HANDLE,)
_ntdll.NtQueryInformationProcess.argtypes = (_HANDLE, ctypes.c_int, _Pointer, wintypes.ULONG, _Pointer)
_ntdll.NtQueryObject.argtypes = (_HANDLE, ctypes.c_int, _Pointer, wintypes.ULONG, _Pointer)

_THIS_PROCESS: Final = _HANDLE(-1)


# --- identities -----------------------------------------------------------------------------------------

_TOKEN_USER, _TOKEN_GROUPS, _TOKEN_PRIVILEGES, _TOKEN_INTEGRITY = 1, 2, 3, 25
_TOKEN_RIGHTS: Final = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0080  # assign, duplicate, lend, query, change defaults
_ONLY_PASS_THROUGH: Final = 1  # of all privileges, keep the one to open a file whatever the directories above it say
_IS_INTEGRITY: Final = 0x20  # marks the entry among the groups that is none
_LOW, _UNTRUSTED = 0x1000, 0x0000
_IMPERSONATION: Final = (2, 2)  # the level at which a borrowed token counts, and the type of token that can be borrowed


def _sid(authority: int, number: int) -> Any:
    """The binary form of S-1-``authority``-``number``."""
    return ctypes.create_string_buffer(bytes([1, 1, 0, 0, 0, 0, 0, authority]) + struct.pack("<I", number), 12)


def _own_token(rights: int) -> Any:
    token = _HANDLE()
    _open_process_token(_THIS_PROCESS, rights, ctypes.byref(token))
    return token


def _ask_token(token: Any, kind: int) -> Any:
    size = _DWORD()
    with contextlib.suppress(OSError):  # asking for the size alone always fails
        _query_token(token, kind, None, 0, ctypes.byref(size))
    answer = ctypes.create_string_buffer(size.value)
    _query_token(token, kind, answer, size, ctypes.byref(size))
    return answer


def _privileges(token: Any) -> Any:
    answer = _ask_token(token, _TOKEN_PRIVILEGES)
    return (_Privilege * _DWORD.from_buffer(answer).value).from_buffer(answer, ctypes.sizeof(_DWORD))


def _set_integrity(token: Any, level: int) -> None:
    sid = _sid(16, level)
    label = _SidAndAttributes(ctypes.addressof(sid), _IS_INTEGRITY)
    _change_token(token, _TOKEN_INTEGRITY, ctypes.byref(label), ctypes.sizeof(label) + len(sid))


@contextlib.contextmanager
def _rights(description: str) -> Iterator[_SecurityAttributes]:
    """Who may use a new object, in the language that Windows has for that."""
    descriptor = _Pointer()
    _parse_descriptor(description, 1, ctypes.byref(descriptor), None)
    try:
        yield _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
    finally:
        _kernel32.LocalFree(descriptor)


@cache
def _identities() -> tuple[Any, Any, str]:
    """The token of nobody, the one that its first thread borrows, and the number of the user."""
    own = _own_token(_TOKEN_RIGHTS)
    user, groups = _ask_token(own, _TOKEN_USER), _ask_token(own, _TOKEN_GROUPS)
    who = _SidAndAttributes.from_buffer(user).sid
    entries = (_SidAndAttributes * _DWORD.from_buffer(groups).value).from_buffer(groups, ctypes.sizeof(_Pointer))
    names = [who, *(entry.sid for entry in entries if not entry.attributes & _IS_INTEGRITY)]
    everything = (_SidAndAttributes * len(names))(*(_SidAndAttributes(name, 0) for name in names))
    no_name, privileges = _sid(0, 0), _privileges(own)
    nothing = _SidAndAttributes(ctypes.addressof(no_name), 0)

    nobody, reader, borrowed, text = _HANDLE(), _HANDLE(), _HANDLE(), wintypes.LPWSTR()
    refused = (len(names), everything, len(privileges), privileges)
    _restrict_token(own, 0, *refused, 1, ctypes.byref(nothing), ctypes.byref(nobody))
    # A thread of a restricted process can only borrow a token that is restricted as well. This one is, to all that the user is.
    _restrict_token(own, _ONLY_PASS_THROUGH, 0, None, 0, None, len(names), everything, ctypes.byref(reader))
    for token in (nobody, reader):
        _set_integrity(token, _LOW)  # Python does not start with less. Whoever has it can change next to nothing
    # Libraries lay what they have borrowed aside for a moment, for example to get random numbers, and are nobody then. They can
    # take it up again only if nothing says who may. It has no name, and no other process ever holds it.
    with _rights("D:NO_ACCESS_CONTROL") as attributes:
        _duplicate_token(reader, _TOKEN_RIGHTS, ctypes.byref(attributes), *_IMPERSONATION, ctypes.byref(borrowed))
    _sid_as_text(who, ctypes.byref(text))
    for token in (own, reader):
        _close_handle(token)
    return nobody, borrowed, str(text.value)


# --- a desktop that nobody sees -------------------------------------------------------------------------

_ACCESS_LIST, _NAME, _EVERYTHING, _WHAT_IS_ALLOWED = 4, 2, 0x1000_0000, 0x0200_0000


@cache
def _hidden_desktop() -> str:
    """The full name of a desktop on a window station without a screen. Both vanish when this process ends.

    Windows names such a station after the user's session, so programs share it, browsers above all. Whoever comes first
    decides who may use it. So it gets exactly the rights that the station of this process has.
    """
    current, size = _current_station(), _DWORD()
    with contextlib.suppress(OSError):  # asking for the size alone always fails
        _rights_of_object(current, ctypes.byref(_DWORD(_ACCESS_LIST)), None, 0, ctypes.byref(size))
    same = ctypes.create_string_buffer(size.value)
    _rights_of_object(current, ctypes.byref(_DWORD(_ACCESS_LIST)), same, size, ctypes.byref(size))
    attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), ctypes.addressof(same), False)
    station = _create_station(None, 0, _WHAT_IS_ALLOWED, ctypes.byref(attributes))

    desktop = f"csci-{os.getpid()}"
    with _rights(
        f"D:(A;;GA;;;{_identities()[2]})(A;;GA;;;SY)S:(ML;;NW;;;LW)"
    ) as ours:  # the user's, and for low integrity
        _enter_station(station)  # a desktop is always made on the station where one is
        try:
            _create_desktop(desktop, None, None, 0, _EVERYTHING, ctypes.byref(ours))
        finally:
            _enter_station(current)
    name = ctypes.create_unicode_buffer(256)
    _describe_object(station, _NAME, name, ctypes.sizeof(name), None)
    return f"{name.value}\\{desktop}"


# --- starting a process ---------------------------------------------------------------------------------

_LIMIT_PROCESSES, _LIMIT_PRIORITY, _LIMIT_MEMORY, _NO_DIALOGS, _END_WITH_US = 0x8, 0x20, 0x100, 0x400, 0x2000
_JOB_LIMITS, _JOB_WINDOWS, _ALL_WINDOW_LIMITS = 9, 4, 0xFF
_SUSPENDED, _DETACHED, _WIDE_ENVIRONMENT, _WITH_ATTRIBUTES = 0x4, 0x8, 0x400, 0x80000
_HANDLES, _JOBS, _CHILDREN, _NO_CHILDREN = 0x2_0002, 0x2_000D, 0x2_000E, 1
_USE_STANDARD_HANDLES: Final = 0x100
_FOREVER, _TIMEOUT = 0xFFFF_FFFF, 0x102


class Process:
    """A process that :func:`start` has started, with as much of :class:`subprocess.Popen` as the sandbox needs."""

    def __init__(self, started: _ProcessInformation, job: int, pipes: list[int]) -> None:
        self.stdin: IO[bytes] = os.fdopen(pipes[0], "wb")
        self.stdout: IO[bytes] = os.fdopen(pipes[1], "rb")
        self.stderr: IO[bytes] = os.fdopen(pipes[2], "rb")
        self.pid: int = started.process_id
        self.returncode: int | None = None
        self._handle, self._job = started.process, job
        weakref.finalize(self, lambda handles: [_close_handle(handle) for handle in handles], (self._handle, job))

    def poll(self) -> int | None:
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.wait(0)
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None:
            milliseconds = _FOREVER if timeout is None else math.ceil(timeout * 1000)
            if _kernel32.WaitForSingleObject(self._handle, milliseconds) == _TIMEOUT:
                raise subprocess.TimeoutExpired("the sandbox process", timeout or 0)
            code = _DWORD()
            _exit_code(self._handle, ctypes.byref(code))
            self.returncode = code.value
        return self.returncode

    def kill(self) -> None:
        _end_job(self._job, 1)


def _job(memory_bytes: int) -> int:
    """What the process can never leave. Its memory counts as soon as it is promised, and not only when it is used."""
    job: int = _create_job(None, None)
    limits = _JobLimits()
    limits.flags = _LIMIT_PROCESSES | _LIMIT_PRIORITY | _LIMIT_MEMORY | _NO_DIALOGS | _END_WITH_US
    limits.active_processes = 1
    limits.priority_class = subprocess.IDLE_PRIORITY_CLASS
    limits.process_memory = memory_bytes
    _set_job(job, _JOB_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits))
    nested = _BOOL()
    _is_in_job(_THIS_PROCESS, None, ctypes.byref(nested))
    if not nested:  # a job within another one cannot have these. They repeat what the desktop of its own does
        _set_job(job, _JOB_WINDOWS, ctypes.byref(_DWORD(_ALL_WINDOW_LIMITS)), ctypes.sizeof(_DWORD))
    return job


def _interpreter(command: list[str], environment: dict[str, str]) -> tuple[list[str], dict[str, str]]:
    """Call Python itself. In a virtual environment, ``python.exe`` only starts the real one, which would be a second process.

    The variable tells the real one which environment it belongs to. The standard library does the same in ``multiprocessing``.
    """
    real = getattr(sys, "_base_executable", None) or sys.executable
    if command[0] != sys.executable or os.path.normcase(real) == os.path.normcase(sys.executable):
        return command, environment
    return [real, *command[1:]], {**environment, "__PYVENV_LAUNCHER__": sys.executable}


def _create(command: list[str], environment: dict[str, str], memory_bytes: int, *, as_nobody: bool) -> Process:
    command, environment = _interpreter(command, environment)
    # Without a console, because that would be a process of its own, even if it has no window.
    flags = _SUSPENDED | _DETACHED | _WIDE_ENVIRONMENT | _WITH_ATTRIBUTES | subprocess.IDLE_PRIORITY_CLASS
    with contextlib.ExitStack() as cleanup:
        ours, theirs = [], []
        for is_input in (True, False, False):
            reading, writing = os.pipe()
            mine, its = (writing, reading) if is_input else (reading, writing)
            cleanup.callback(os.close, its)
            ours.append(mine)
            theirs.append(msvcrt.get_osfhandle(its))
            os.set_handle_inheritable(theirs[-1], True)
        with contextlib.ExitStack() as undo:
            for mine in ours:
                undo.callback(os.close, mine)
            job = _job(memory_bytes)
            undo.callback(_close_handle, job)

            handles, jobs, children = (_HANDLE * 3)(*theirs), (_HANDLE * 1)(job), _DWORD(_NO_CHILDREN)
            attributes = {_HANDLES: handles, _JOBS: jobs, _CHILDREN: children}
            size = _Size()
            _kernel32.InitializeProcThreadAttributeList(None, len(attributes), 0, ctypes.byref(size))
            listed = ctypes.create_string_buffer(size.value)
            if not _kernel32.InitializeProcThreadAttributeList(listed, len(attributes), 0, ctypes.byref(size)):
                raise ctypes.WinError(ctypes.get_last_error())
            cleanup.callback(_kernel32.DeleteProcThreadAttributeList, listed)
            for number, value in attributes.items():
                _set_attribute(listed, 0, number, ctypes.byref(value), ctypes.sizeof(value), None, None)

            startup = _StartupInfo(size=ctypes.sizeof(_StartupInfo), flags=_USE_STANDARD_HANDLES)
            startup.standard_handles = handles
            startup.attributes = ctypes.addressof(listed)
            if as_nobody:
                startup.desktop = _hidden_desktop()
            block = ctypes.create_unicode_buffer(
                "".join(f"{name}={environment[name]}\0" for name in sorted(environment))
            )
            line = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
            started = _ProcessInformation()
            request = (
                *(command[0], line, None, None, True, flags, block),
                *(os.environ["SYSTEMROOT"], ctypes.byref(startup), ctypes.byref(started)),
            )
            if as_nobody:
                _create_process_as(_identities()[0], *request)
            else:
                _create_process(*request)
            cleanup.callback(_close_handle, started.thread)
            undo.callback(_close_handle, started.process)  # it ends when its job is closed, right after this
            if as_nobody:
                _lend_token(ctypes.byref(_HANDLE(started.thread)), _identities()[1])
            _resume(started.thread)
            undo.pop_all()
            return Process(started, job, ours)


_deciding: Final = threading.Lock()


@cache
def _can_be_nobody(environment: tuple[tuple[str, str], ...]) -> bool:
    """Whether Python starts on this computer as nobody, with the library that needs the most.

    Found out with a program of our own. If a kernel could make this fail, it could choose the weaker sandbox.
    """
    try:
        process = _create([sys.executable, "-I", "-c", "import ctypes"], dict(environment), 2**30, as_nobody=True)
    except OSError:
        return False
    try:
        return process.wait(_STARTING_SECONDS) == 0
    except subprocess.TimeoutExpired:
        return False
    finally:
        process.kill()


def start(command: list[str], environment: dict[str, str], memory_bytes: int) -> Process:
    """Start a Python process with as few rights as this system allows, and never more memory than ``memory_bytes``.

    It has to call :func:`apply` before it looks at anything that it should not trust.
    """
    with _deciding:
        as_nobody = _can_be_nobody(tuple(environment.items()))
    return _create(command, environment, memory_bytes, as_nobody=as_nobody)


# --- inside the process ---------------------------------------------------------------------------------

# Each of them closes a way that the token closes as well, or one into the system itself, and none can be taken back. System
# calls for windows stay possible: that can only be forbidden to a process that has never made one, and Python has by then.
_POLICIES: Final = {
    6: 0x1,  # no extensions of other programs, such as input methods and hooks, are loaded into this process
    8: 0x1,  # only libraries signed by Microsoft can be loaded from now on
    9: 0x1,  # no fonts but those of the system
    10: 0x7,  # no libraries from the network, or from places where anybody may write; those of the system come first
    13: 0x1,  # no other processes
}
_CHANGE_PRIVILEGES, _REMOVED = 0x0020, 0x4
_ALL_HANDLES, _TYPE_OF_OBJECT, _TOO_SMALL = 51, 2, 0xC000_0004
_GENERIC_READ, _SHARE_ALL, _OPEN_EXISTING = 0x8000_0000, 7, 3


def apply() -> list[str]:
    """Give up, for good, whatever this process does not need to compute. Returns the names of the walls that stand."""
    for policy, value in _POLICIES.items():
        with contextlib.suppress(OSError):  # this version of Windows does not have it
            _set_policy(policy, ctypes.byref(_DWORD(value)), ctypes.sizeof(_DWORD))
    limits = _JobLimits()
    in_job = _kernel32.QueryInformationJobObject(None, _JOB_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits), None)
    walls = [JOB_OBJECT] if in_job and limits.flags & _LIMIT_MEMORY else []

    own = _own_token(_TOKEN_RIGHTS | _CHANGE_PRIVILEGES)
    is_nobody = bool(_advapi32.IsTokenRestricted(own))
    privileges = _privileges(own)
    if privileges:
        _remove_privileges(own, privileges)
    _set_integrity(own, _UNTRUSTED)
    _close_handle(own)
    if not is_nobody:
        return [NO_WRITING, *walls]
    _return_token()
    _close_tokens()
    _try_the_door()
    return [NOBODY, *walls]


def _remove_privileges(token: Any, privileges: Any) -> None:
    for privilege in privileges:
        privilege.attributes = _REMOVED
    count = len(privileges)
    change = ctypes.create_string_buffer(struct.pack("<I", count) + bytes(privileges))
    _change_privileges(token, False, change, 0, None, None)


def _close_tokens() -> None:
    """The system keeps the borrowed identity at hand where it loads libraries. Nobody shall find it there."""
    size, status = 2**15, _TOO_SMALL
    while status == _TOO_SMALL:
        size *= 2
        handles = ctypes.create_string_buffer(size)
        status = _ntdll.NtQueryInformationProcess(_THIS_PROCESS, _ALL_HANDLES, handles, size, None) & 0xFFFF_FFFF
    if status:
        raise OSError(f"cannot list the handles of the sandbox process: {status:#x}")
    count = _Size.from_buffer(handles).value
    for entry in (_HandleEntry * count).from_buffer(handles, 2 * ctypes.sizeof(_Size)):
        answer = ctypes.create_string_buffer(1024)
        if _ntdll.NtQueryObject(entry.handle, _TYPE_OF_OBJECT, answer, len(answer), None) == 0:
            length, where = (
                wintypes.USHORT.from_buffer(answer).value,
                _Pointer.from_buffer(answer, ctypes.sizeof(_Pointer)),
            )
            if ctypes.wstring_at(where, length // 2) == "Token":
                _close_handle(entry.handle)


def _try_the_door() -> None:
    """What everybody may open must be closed now, and so must be what the user may. Otherwise nothing above is true."""
    for name in ("NUL", sys.executable):
        if _kernel32.CreateFileW(name, _GENERIC_READ, _SHARE_ALL, None, _OPEN_EXISTING, 0, None) != _Pointer(-1).value:
            raise OSError("the sandbox process can still open files")
