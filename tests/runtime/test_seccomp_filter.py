"""The system call filter, checked by interpreting it. Covers every architecture from any machine."""

from __future__ import annotations

import errno
import struct

import pytest

from csci.runtime import lockdown

ALLOW, KILL = 0x7FFF_0000, 0x8000_0000
REFUSE, NO_SUCH_CALL = 0x0005_0000 | errno.EPERM, 0x0005_0000 | errno.ENOSYS  # 38, but only on Linux
THREAD = 0x003D_0F00  # the flags glibc passes to clone for a new thread
PROCESS = 0x0120_0011  # and for fork


def decide(program: bytes, architecture: int, number: int, first_argument: int = 0) -> int:
    """A minimal interpreter for classic BPF, enough for the instructions the filter uses."""
    data = struct.pack("<IIQQ", number, architecture, 0, first_argument)
    position = accumulator = 0
    while True:
        code, jump_true, jump_false, value = struct.unpack_from("<HBBI", program, position * 8)
        position += 1
        if code == 0x20:
            (accumulator,) = struct.unpack_from("<I", data, value)
        elif code == 0x06:
            return int(value)
        else:
            taken = {0x15: accumulator == value, 0x35: accumulator >= value, 0x45: accumulator & value != 0}[code]
            position += jump_true if taken else jump_false


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_every_system_call(machine: str) -> None:
    column, architecture = lockdown._ARCHITECTURES[machine]
    program = lockdown.build_filter(machine)
    allowed = {numbers[column] for numbers in lockdown._ALLOWED.values()}
    clone, clone3 = lockdown._CLONE[column], lockdown._CLONE3[column]
    for number in [*range(1000), 0x4000_0000, 0x4000_0000 + 1, 0xFFFF_FFFF]:
        expected = ALLOW if number in allowed else NO_SUCH_CALL if number == clone3 else REFUSE
        assert decide(program, architecture, number) == expected, number
    assert decide(program, architecture, clone, THREAD) == ALLOW
    assert decide(program, architecture, clone, PROCESS) == REFUSE
    assert decide(program, 0x4000_0003, 1) == KILL, "a 32-bit call would mean something else entirely"


# From the kernel's uapi headers. What a hostile kernel would want most.
DANGEROUS = {
    "x86_64": {"open": 2, "socket": 41, "connect": 42, "fork": 57, "execve": 59, "kill": 62, "ptrace": 101, "mount": 165,
               "openat": 257, "unshare": 272, "perf_event_open": 298, "process_vm_writev": 311, "memfd_create": 319,
               "bpf": 321, "execveat": 322, "io_uring_setup": 425, "pidfd_open": 434, "openat2": 437, "prctl": 157},
    "aarch64": {"openat": 56, "mount": 40, "unshare": 97, "ptrace": 117, "kill": 129, "prctl": 167, "socket": 198,
                "connect": 203, "execve": 221, "perf_event_open": 241, "process_vm_writev": 271, "memfd_create": 279,
                "bpf": 280, "execveat": 281, "io_uring_setup": 425, "pidfd_open": 434, "openat2": 437},
}  # fmt: skip


@pytest.mark.parametrize("machine", DANGEROUS)
def test_dangerous_calls_are_refused(machine: str) -> None:
    program, (_, architecture) = lockdown.build_filter(machine), lockdown._ARCHITECTURES[machine]
    for name, number in DANGEROUS[machine].items():
        assert decide(program, architecture, number) == REFUSE, name
