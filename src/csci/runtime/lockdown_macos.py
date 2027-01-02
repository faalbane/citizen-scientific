"""The second wall on macOS: Seatbelt, the sandbox in which browsers keep the pages of strangers.

The sandbox process may do what an interpreter plus a JIT compiler needs once everything is loaded, and nothing else: use the
pipes it already has, manage its own memory and threads, read clocks, exit. That is the same list as on Linux, where seccomp
enforces it.

* **Version 3 of the language.** Most profiles are written in version 1. There, ``(deny default)`` leaves a quarter of all
  operations open, among them reading the environment of other processes and the serial number of the computer.
* **No messages.** Nearly everything on a Mac is a service that one asks by sending it a message: the keychain, the clipboard,
  the window server, launchd. Without the calls that send one, it does not even matter which of them this process was connected
  to before.
* **Memory** is the harness's business. macOS could limit nothing but address space, and its own library reserves that by the
  hundred megabytes whenever it likes. So the harness looks how much the process really uses.

``sandbox_init`` is marked as deprecated, because Apple wants applications to say in their bundle what they need. For a process
without a bundle there is nothing else, and browsers use it too.
"""

from __future__ import annotations

import ctypes
import errno
import os
import signal
import struct
from typing import Final

_LIBRARY: Final = "/usr/lib/libsandbox.1.dylib"

# Names as in <sys/syscall.h> and <mach/syscall_sw.h>. Not every macOS has all of them.
_SYSTEM_CALLS: Final = (
    *("read", "read_nocancel", "write", "write_nocancel", "writev", "writev_nocancel", "close", "close_nocancel"),
    *("mmap", "munmap", "mprotect", "madvise", "mincore", "map_with_linking_np"),
    *("bsdthread_create", "bsdthread_terminate", "bsdthread_ctl", "__disable_threadsignal", "thread_selfid"),
    *("psynch_mutexwait", "psynch_mutexdrop"),
    *("psynch_cvwait", "psynch_cvsignal", "psynch_cvbroad", "psynch_cvclrprepost"),
    *("psynch_rw_rdlock", "psynch_rw_longrdlock", "psynch_rw_wrlock", "psynch_rw_yieldwrlock", "psynch_rw_unlock"),
    *("ulock_wait", "ulock_wait2", "ulock_wake", "__semwait_signal", "__semwait_signal_nocancel"),
    *("sigaction", "sigprocmask", "__pthread_sigmask", "sigaltstack", "sigreturn", "__pthread_kill"),
    *("gettimeofday", "getentropy", "getpid", "getppid", "issetugid", "getrusage", "exit"),
)
_MACH_TRAPS: Final = (
    *("_kernelrpc_mach_vm_allocate_trap", "_kernelrpc_mach_vm_deallocate_trap", "_kernelrpc_mach_vm_map_trap"),
    *("_kernelrpc_mach_vm_protect_trap", "_kernelrpc_mach_vm_purgable_control_trap"),
    "mach_vm_reclaim_update_kernel_accounting_trap",
    # Some functions of the system, such as realloc() for large pieces, first try to send a message to the kernel, and do without
    # if that fails. But they want a port to put the answer in, and end the process if they cannot have one.
    *("mach_reply_port", "_kernelrpc_mach_port_construct_trap", "_kernelrpc_mach_port_mod_refs_trap"),
    *("_kernelrpc_mach_port_deallocate_trap", "_kernelrpc_mach_port_destruct_trap"),
    *("swtch", "swtch_pri", "syscall_thread_switch"),
    *("mach_timebase_info_trap", "mach_wait_until", "clock_sleep_trap"),
)

_RUSAGE_INFO_V0, _RUSAGE_INFO_V0_BYTES, _OFFSET_FOOTPRINT = 0, 96, 72
_CRASHES: Final = ("SIGABRT", "SIGBUS", "SIGFPE", "SIGILL", "SIGSEGV", "SIGTRAP")


def profile() -> str:
    """What the sandbox process may do, in Seatbelt's dialect of Scheme."""
    # With reports, a hostile process could fill the log of the system with its attempts.
    rules = ["(version 3)", "(deny default (with no-report))"]
    for operation, kind, prefix, names in (
        ("syscall-unix", "syscall-number", "SYS_", _SYSTEM_CALLS),
        ("syscall-mach", "machtrap-number", "MSC_", _MACH_TRAPS),
    ):
        rules += [f"(if (defined? '{prefix}{name}) (allow {operation} ({kind} {prefix}{name})))" for name in names]
    return "\n".join(rules)


def confine() -> bool:
    """Put up the wall around this process and all of its threads, for good. Returns False if this system does not have it.

    That is so on a macOS that does not know such a profile yet, or no longer has the function, and inside another sandbox, which
    nobody can leave for a second one. Raises OSError if anything else is wrong.
    """
    try:
        library = ctypes.CDLL(_LIBRARY, use_errno=True)
        library.sandbox_init.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p)]
    except (OSError, AttributeError):
        return False
    complaint = ctypes.c_char_p()
    ctypes.set_errno(0)  # and it stays like this if the profile makes no sense to this system
    if library.sandbox_init(profile().encode(), 0, ctypes.byref(complaint)) != 0:
        code = ctypes.get_errno()
        if code in (0, errno.EPERM):
            return False
        raise OSError(code, f"sandbox_init: {(complaint.value or b'').decode(errors='replace')}")
    return _stands()


def _stands() -> bool:
    """Whether the system really refuses. Nobody has tried this on every macOS there is."""
    for forbidden in (lambda: os.open("/", os.O_RDONLY), os.pipe):  # a file, and a system call that is not on the list
        try:
            forbidden()
        except PermissionError:
            continue
        return False
    return True


def end_without_a_report() -> None:
    """Let this process simply exit where it would crash.

    After a crash, macOS writes a report into the home directory of the volunteer and may open a window. A kernel that is too much
    for the compiler must not be able to do that, again and again.
    """
    libc = ctypes.CDLL(None)
    libc.signal.argtypes = [ctypes.c_int, ctypes.c_void_p]
    for name in _CRASHES:
        libc.signal(
            getattr(signal, name), ctypes.cast(libc._exit, ctypes.c_void_p)
        )  # called with the number of the signal


def footprint(pid: int) -> int:
    """The memory that a process takes away from others, in bytes, as Activity Monitor shows it. 0 if there is no such process."""
    libc = ctypes.CDLL(None)
    usage = ctypes.create_string_buffer(_RUSAGE_INFO_V0_BYTES)
    if libc.proc_pid_rusage(ctypes.c_int(pid), _RUSAGE_INFO_V0, usage) != 0:
        return 0
    return int(struct.unpack_from("<Q", usage, _OFFSET_FOOTPRINT)[0])
