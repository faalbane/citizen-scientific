"""Drop every operating-system privilege the sandbox process does not need.

WebAssembly already confines the guest. This is the second wall, for the day somebody finds a hole in the first
one: before any untrusted byte is parsed, the process gives up opening files, creating sockets, starting programs
and signalling other processes, permanently.

* **Linux**: Landlock denies the file system and TCP; a seccomp allowlist refuses every system call the engine has
  no use for. Works unprivileged.
* **macOS**: Seatbelt allows no more than that either, see :mod:`csci.runtime.lockdown_macos`.
* **Windows**: only the WebAssembly sandbox and process separation for now.

:func:`apply` reports what was achieved so the harness can tell the volunteer instead of pretending.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import signal
import struct
import sys
import time
from pathlib import Path
from typing import Final

if sys.platform == "darwin":
    from csci.runtime import lockdown_macos

_PR_SET_PDEATHSIG = 1
_PR_SET_NO_NEW_PRIVS = 38
_SECCOMP_SET_MODE_FILTER, _SECCOMP_FILTER_FLAG_TSYNC = 1, 1
_SYS_LANDLOCK_CREATE_RULESET, _SYS_LANDLOCK_RESTRICT_SELF = 444, 446  # same numbers on every architecture

_BPF_LD_W_ABS, _BPF_JEQ, _BPF_JGE, _BPF_JSET, _BPF_RET = 0x20, 0x15, 0x35, 0x45, 0x06
_RET_ALLOW, _RET_ERRNO, _RET_KILL = 0x7FFF_0000, 0x0005_0000, 0x8000_0000
_OFFSET_NR, _OFFSET_ARCH, _OFFSET_ARG0_LOW = 0, 4, 16
_X32_SYSCALL_BIT = 0x4000_0000
_CLONE_THREAD = 0x0001_0000

_PATIENCE_SECONDS = 5.0

# What an interpreter plus a JIT compiler needs once everything is loaded: use the pipes it already has, manage its
# own memory and threads, read clocks, exit. (x86-64 number, arm64 number); None where the call does not exist.
_ALLOWED: Final[dict[str, tuple[int | None, int | None]]] = {
    "read": (0, 63),
    "write": (1, 64),
    "readv": (19, 65),
    "writev": (20, 66),
    "pread64": (17, 67),
    "pwrite64": (18, 68),
    "close": (3, 57),
    "close_range": (436, 436),
    "fstat": (5, 80),
    "lseek": (8, 62),
    "poll": (7, None),
    "ppoll": (271, 73),
    "fcntl": (72, 25),
    "dup": (32, 23),
    "mmap": (9, 222),
    "mprotect": (10, 226),
    "munmap": (11, 215),
    "mremap": (25, 216),
    "madvise": (28, 233),
    "mincore": (27, 232),
    "brk": (12, 214),
    "membarrier": (324, 283),
    "rt_sigaction": (13, 134),
    "rt_sigprocmask": (14, 135),
    "rt_sigreturn": (15, 139),
    "sigaltstack": (131, 132),
    "futex": (202, 98),
    "set_robust_list": (273, 99),
    "get_robust_list": (274, 100),
    "rseq": (334, 293),
    "set_tid_address": (218, 96),
    "gettid": (186, 178),
    "getpid": (39, 172),
    "getppid": (110, 173),
    "sched_yield": (24, 124),
    "sched_getaffinity": (204, 123),
    "sched_getparam": (143, 121),
    "sched_getscheduler": (145, 120),
    "getrusage": (98, 165),
    "sysinfo": (99, 179),
    "uname": (63, 160),
    "getrandom": (318, 278),
    "clock_gettime": (228, 113),
    "clock_getres": (229, 114),
    "clock_nanosleep": (230, 115),
    "nanosleep": (35, 101),
    "gettimeofday": (96, 169),
    "restart_syscall": (219, 128),
    "exit": (60, 93),
    "exit_group": (231, 94),
}
_CLONE: Final = (56, 220)
_CLONE3: Final = (435, 435)
_SECCOMP: Final = (317, 277)
_ARCHITECTURES: Final = {"x86_64": (0, 0xC000_003E), "aarch64": (1, 0xC000_00B7)}


def _libc() -> ctypes.CDLL:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    libc.syscall.restype = ctypes.c_long
    return libc


def _fail(what: str) -> OSError:
    code = ctypes.get_errno()
    return OSError(code, f"{what}: {os.strerror(code)}")


def _landlock(libc: ctypes.CDLL) -> bool:
    """Forbid opening any file and any TCP use. Returns False on kernels without Landlock (before 5.13)."""
    abi = libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    if abi < 1:
        return False
    file_rights = (1 << {1: 13, 2: 14, 3: 15, 4: 15}.get(abi, 16)) - 1
    attributes = [file_rights]
    if abi >= 4:
        attributes.append(0b11)  # bind and connect TCP
    if abi >= 6:
        attributes.append(0b11)  # abstract unix sockets, signals to processes outside this sandbox
    ruleset = struct.pack(f"<{len(attributes)}Q", *attributes)
    # No rule is ever added, so everything handled above is denied everywhere.
    fd = libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, ruleset, ctypes.c_size_t(len(ruleset)), ctypes.c_uint32(0))
    if fd < 0:
        raise _fail("landlock_create_ruleset")
    try:
        if libc.syscall(_SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
            raise _fail("landlock_restrict_self")
    finally:
        os.close(fd)
    return True


def _instruction(code: int, k: int, jump_true: int = 0, jump_false: int = 0) -> bytes:
    return struct.pack("<HBBI", code, jump_true, jump_false, k)


def build_filter(machine: str) -> bytes:
    """The seccomp program for ``machine`` as raw ``struct sock_filter`` records."""
    column, audit_arch = _ARCHITECTURES[machine]
    refuse = _instruction(_BPF_RET, _RET_ERRNO | errno.EPERM)
    allow = _instruction(_BPF_RET, _RET_ALLOW)
    program = [
        _instruction(_BPF_LD_W_ABS, _OFFSET_ARCH),
        _instruction(_BPF_JEQ, audit_arch, 1, 0),
        _instruction(_BPF_RET, _RET_KILL),
        _instruction(_BPF_LD_W_ABS, _OFFSET_NR),
        # The x32 ABI aliases every x86-64 call under a second number.
        _instruction(_BPF_JGE, _X32_SYSCALL_BIT, 0, 1),
        refuse,
    ]
    for numbers in _ALLOWED.values():
        number = numbers[column]
        if number is not None:
            program += [_instruction(_BPF_JEQ, number, 0, 1), allow]
    program += [
        # clone3 passes its flags through memory, where a filter cannot see them. ENOSYS makes libc use clone.
        _instruction(_BPF_JEQ, _CLONE3[column], 0, 1),
        _instruction(_BPF_RET, _RET_ERRNO | errno.ENOSYS),
        # clone may create threads, never processes.
        _instruction(_BPF_JEQ, _CLONE[column], 0, 3),
        _instruction(_BPF_LD_W_ABS, _OFFSET_ARG0_LOW),
        _instruction(_BPF_JSET, _CLONE_THREAD, 0, 1),
        allow,
        refuse,
    ]
    return b"".join(program)


class _SockFprog(ctypes.Structure):
    _fields_ = (("len", ctypes.c_ushort), ("filter", ctypes.c_void_p))


def _seccomp(libc: ctypes.CDLL) -> bool:
    machine = platform.machine()
    if machine not in _ARCHITECTURES or struct.calcsize("P") != 8:
        return False
    program = build_filter(machine)
    buffer = ctypes.create_string_buffer(program, len(program))
    descriptor = _SockFprog(len(program) // 8, ctypes.addressof(buffer))
    # TSYNC: a filter otherwise binds only the calling thread, and every thread shares this process's memory.
    result = libc.syscall(
        _SECCOMP[_ARCHITECTURES[machine][0]],
        ctypes.c_uint(_SECCOMP_SET_MODE_FILTER),
        ctypes.c_uint(_SECCOMP_FILTER_FLAG_TSYNC),
        ctypes.byref(descriptor),
    )
    if result != 0:
        if ctypes.get_errno() in (errno.ENOSYS, errno.EINVAL):  # this Linux was built without it, or is older than 3.17
            return False
        raise _fail("seccomp")
    return True


def lower_group_priority(pid: int) -> bool:
    """Let everything else go before the session that ``pid`` leads. Returns False if it is worth trying again soon.

    Desktops divide the processor between sessions first, and every sandbox process has its own. Within a session, its low
    priority puts it behind nobody.
    """
    try:
        Path(f"/proc/{pid}/autogroup").write_text("19", encoding="ascii")
    except BlockingIOError:  # ordinary users may do this ten times a second
        return False
    except OSError:  # this system does not divide it like that
        pass
    return True


def lower_priority() -> None:
    """Run only when the machine's owner is not using the CPU."""
    if sys.platform == "linux":
        try:
            os.sched_setscheduler(0, os.SCHED_IDLE, os.sched_param(0))
        except OSError:
            os.nice(19)
    elif sys.platform != "win32":
        os.nice(19)


def end_with_the_harness() -> None:
    """Have the system end this process when the thread that started it is gone, even if this process is paused then."""
    if sys.platform == "linux":
        _libc().prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)


def limit_memory(cap: int) -> None:
    """Cap this process's writable memory, so that a hostile module cannot use more than the owner of this computer allows.

    Not even while it is being compiled. If the cap is too low for a module, that is a host error and not a wrong result: the
    guest's memory is reserved in full before it starts. On macOS, the harness keeps the limit, see :func:`footprint`.
    """
    if sys.platform == "linux":
        import resource  # noqa: PLC0415 - POSIX only

        _, hard = resource.getrlimit(resource.RLIMIT_DATA)
        if hard != resource.RLIM_INFINITY:
            cap = min(cap, hard)
        resource.setrlimit(resource.RLIMIT_DATA, (cap, cap))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))


def footprint(pid: int) -> int:
    """The memory that a sandbox process uses, in bytes, where the harness has to watch it, because the system does not.

    0 on all other systems.
    """
    if sys.platform == "darwin":
        return lockdown_macos.footprint(pid)
    return 0


def _wait_until_alone() -> None:
    """Return once this process has a single thread. Landlock binds only the calling thread and those it starts later.

    A thread that has ended, and was even joined, stays on the kernel's list for another moment.
    """
    deadline = time.monotonic() + _PATIENCE_SECONDS
    while (threads := sum(1 for _ in Path("/proc/self/task").iterdir())) != 1:
        if time.monotonic() > deadline:
            raise RuntimeError(f"cannot lock down a process that already has {threads} threads")
        time.sleep(0.001)


def apply() -> list[str]:
    """Give up privileges for good. Returns the names of the mechanisms now in force.

    Raises OSError if a mechanism exists on this system but could not be applied: that is a broken environment, not
    a reason to carry on with less protection.
    """
    if sys.platform == "darwin":
        lockdown_macos.end_without_a_report()
        return ["seatbelt"] if lockdown_macos.confine() else []
    if sys.platform != "linux":
        return []
    _wait_until_alone()
    libc = _libc()
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise _fail("no_new_privs")
    active = []
    if _landlock(libc):
        active.append("landlock")
    if _seccomp(libc):
        active.append("seccomp")
    return active
