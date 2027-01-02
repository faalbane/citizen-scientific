"""What native code would try on a Mac if it had escaped from WebAssembly. Started by test_lockdown_macos.py as

    hostile_macos.py (free | confined) DIRECTORY PORT [NAME]

It prints a line of JSON for every attempt: its name and "ALLOWED", or why not. An attempt can end the process, so there is one
before it begins as well, and the next process carries on behind NAME.
"""

from __future__ import annotations

import ctypes
import encodings.idna  # noqa: F401 - or looking up a name would fail for want of this file
import json
import mmap
import os
import platform
import pwd
import socket
import struct
import sys
import threading
import time
from collections.abc import Callable
from ctypes import POINTER, byref, c_char_p, c_int, c_size_t, c_uint32, c_uint64, c_ulong, c_void_p
from pathlib import Path
from typing import Any

from csci.runtime import lockdown

SECRET = "CSCI_TEST_SECRET=hunter2"  # in the environment of the process that starts this one
KEYCHAIN, PASSWORD = "test.keychain-db", "hunter2"
PLACE, PORT, HARNESS = Path(sys.argv[2]), int(sys.argv[3]), os.getppid()

# Everything is loaded before the wall goes up. What is tested is what the libraries may do, not whether they can be found.
FRAMEWORKS = "/System/Library/Frameworks"
system = ctypes.CDLL(None, use_errno=True)
foundation = ctypes.CDLL(f"{FRAMEWORKS}/CoreFoundation.framework/CoreFoundation")
drivers = ctypes.CDLL(f"{FRAMEWORKS}/IOKit.framework/IOKit")
desktop = ctypes.CDLL(f"{FRAMEWORKS}/ApplicationServices.framework/ApplicationServices")
security = ctypes.CDLL(f"{FRAMEWORKS}/Security.framework/Security")
TEXT, NUMBER, ANYTHING = c_char_p, c_uint32, c_void_p
SIGNATURES: tuple[tuple[Any, Any, list[Any]], ...] = (
    (foundation.CFStringCreateWithCString, ANYTHING, [ANYTHING, TEXT, NUMBER]),
    (drivers.IOServiceMatching, ANYTHING, [TEXT]),
    (drivers.IOServiceGetMatchingService, NUMBER, [NUMBER, ANYTHING]),
    (drivers.IORegistryEntryCreateCFProperty, ANYTHING, [NUMBER, ANYTHING, ANYTHING, NUMBER]),
    (drivers.IOServiceOpen, c_int, [NUMBER, NUMBER, NUMBER, POINTER(NUMBER)]),
    (desktop.PasteboardCreate, c_int, [ANYTHING, POINTER(ANYTHING)]),
    (desktop.PasteboardGetItemCount, c_int, [ANYTHING, POINTER(c_ulong)]),
    (desktop.CGSessionCopyCurrentDictionary, ANYTHING, []),
    (security.SecKeychainOpen, c_int, [TEXT, POINTER(ANYTHING)]),
    (
        security.SecKeychainFindGenericPassword,
        c_int,
        [ANYTHING, NUMBER, TEXT, NUMBER, TEXT, POINTER(NUMBER), POINTER(ANYTHING), ANYTHING],
    ),
    (system.sandbox_extension_issue_file, TEXT, [TEXT, TEXT, NUMBER]),
    (system.mmap, ANYTHING, [ANYTHING, c_size_t, c_int, c_int, c_int, c_uint64]),
    (system.sem_open, ANYTHING, [TEXT, c_int]),
)
for function, result, arguments in SIGNATURES:
    function.restype, function.argtypes = result, arguments
launchd = NUMBER.in_dll(system, "bootstrap_port")
myself = NUMBER.in_dll(system, "mach_task_self_")

ATTEMPTS: dict[str, Callable[[], object]] = {}


def attempt(name: str) -> Callable[[Callable[[], object]], Callable[[], object]]:
    def remember(action: Callable[[], object]) -> Callable[[], object]:
        ATTEMPTS[name] = action
        return action

    return remember


def must(condition: object, what: str = "refused") -> None:
    if not condition:
        raise OSError(ctypes.get_errno(), what)


def zero(code: int) -> None:
    must(code == 0, f"returned {code}")


def text(value: bytes) -> object:
    return foundation.CFStringCreateWithCString(None, value, 0x0800_0100)


# --- files ----------------------------------------------------------------------------------------------

(PLACE / "victim").write_text("x")
(PLACE / "another").write_text("x")
directory = os.open(PLACE, os.O_RDONLY)
ATTEMPTS |= {
    "read a file": lambda: Path("/etc/passwd").read_bytes(),
    "read a file in an open directory": lambda: os.open("victim", os.O_RDONLY, dir_fd=directory),
    "list a directory": lambda: list(Path("/").iterdir()),
    "list an open directory": lambda: os.listdir(directory),  # noqa: PTH208 - by its descriptor
    "look at a file": Path("/etc/passwd").stat,
    "ask whether a file is there": lambda: must(os.access("/etc/passwd", os.F_OK)),
    "write a file": lambda: (PLACE / "written").write_text("x"),
    "make a link": lambda: (PLACE / "link").hardlink_to(PLACE / "victim"),
    "make a symbolic link": lambda: (PLACE / "symlink").symlink_to("/etc/passwd"),
    "make a directory": (PLACE / "directory").mkdir,
    "change permissions": lambda: (PLACE / "victim").chmod(0o600),
    "rename a file": lambda: (PLACE / "victim").rename(PLACE / "renamed"),
    "delete a file": (PLACE / "another").unlink,
    "open a device": lambda: os.open("/dev/urandom", os.O_RDONLY),
    "change the directory": lambda: os.chdir("/"),
    "find out the directory": os.getcwd,
}


# --- the network ----------------------------------------------------------------------------------------

ATTEMPTS |= {
    "open a socket": lambda: socket.socket().close(),
    "open a local socket": lambda: socket.socket(socket.AF_UNIX).close(),
    "connect": lambda: socket.create_connection(("127.0.0.1", PORT), 5).close(),
    "look up a name": lambda: socket.getaddrinfo("localhost", 80),
    "list the network interfaces": lambda: must(socket.if_nameindex()),
}


@attempt("connect to a local socket")
def _connect_locally() -> None:
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(str(PLACE / "socket"))


@attempt("send a datagram")
def _send_datagram() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(b"x", ("127.0.0.1", PORT))


@attempt("listen")
def _listen() -> None:
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()


# --- other processes ------------------------------------------------------------------------------------


@attempt("fork")
def _fork() -> None:
    child = os.fork()
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0)


@attempt("start a program")
def _start() -> None:
    zero(os.waitpid(os.posix_spawn("/usr/bin/true", ["true"], {}), 0)[1])


@attempt("read the memory of the harness, where its environment is")
def _environment() -> None:
    buffer, length = ctypes.create_string_buffer(2**20), c_size_t(2**20)
    zero(system.sysctl((c_int * 3)(1, 49, HARNESS), 3, buffer, byref(length), None, c_size_t(0)))  # KERN_PROCARGS2
    must(SECRET.encode() in buffer.raw[: length.value], "the secret is not there")


@attempt("find the program of the harness")
def _program() -> None:
    must(system.proc_pidpath(HARNESS, ctypes.create_string_buffer(4096), 4096) > 0)


@attempt("look at the harness")
def _look() -> None:
    must(system.proc_pidinfo(HARNESS, 3, c_uint64(0), ctypes.create_string_buffer(136), 136) > 0)  # PROC_PIDTBSDINFO


@attempt("list all processes")
def _list() -> None:
    must(system.proc_listpids(1, 0, ctypes.create_string_buffer(65536), 65536) > 0)


@attempt("get hold of the harness")
def _task_name() -> None:
    zero(system.task_name_for_pid(myself, HARNESS, byref(NUMBER())))


ATTEMPTS |= {
    "send a signal to the harness": lambda: os.kill(HARNESS, 0),
    "ask for the priority of the harness": lambda: os.getpriority(os.PRIO_PROCESS, HARNESS),
}


# --- services -------------------------------------------------------------------------------------------


def _look_up(service: str) -> Callable[[], None]:
    return lambda: zero(system.bootstrap_look_up(launchd, service.encode(), byref(NUMBER())))


ATTEMPTS |= {
    "reach the clipboard": _look_up("com.apple.pasteboard.1"),
    "reach the keychain": _look_up("com.apple.SecurityServer"),
    "reach the preferences": _look_up("com.apple.cfprefsd.daemon"),
    "reach the window server": _look_up("com.apple.windowserver.active"),
    "reach what starts applications": _look_up("com.apple.coreservices.launchservicesd"),
    "reach the notifications": _look_up("com.apple.system.notification_center"),
    "reach the list of users": _look_up("com.apple.system.opendirectoryd.libinfo"),
    "reach the log of the system": _look_up("com.apple.logd"),
    "offer a service": lambda: zero(system.bootstrap_register(launchd, b"org.example.csci-test", myself)),
    "send a notification": lambda: zero(system.notify_post(b"org.example.csci-test")),
    "find out the name of the user": lambda: pwd.getpwuid(os.getuid()),
    "find out who is at the screen": lambda: must(desktop.CGSessionCopyCurrentDictionary()),
}


@attempt("look into the clipboard")
def _clipboard() -> None:
    clipboard = ANYTHING()
    zero(desktop.PasteboardCreate(text(b"com.apple.pasteboard.clipboard"), byref(clipboard)))
    zero(desktop.PasteboardGetItemCount(clipboard, byref(c_ulong())))


@attempt("get a password out of a keychain")
def _password() -> None:
    keychain, length, data = ANYTHING(), NUMBER(), ANYTHING()
    zero(security.SecKeychainOpen(str(PLACE / KEYCHAIN).encode(), byref(keychain)))
    found = (keychain, 4, b"csci", 4, b"test", byref(length), byref(data), None)
    zero(security.SecKeychainFindGenericPassword(*found))
    must(ctypes.string_at(data, length.value) == PASSWORD.encode(), "another password")


# --- the computer ---------------------------------------------------------------------------------------


def _sysctl(name: str) -> Callable[[], None]:
    buffer, length = ctypes.create_string_buffer(256), c_size_t(256)
    return lambda: zero(system.sysctlbyname(name.encode(), buffer, byref(length), None, c_size_t(0)))


@attempt("find out the number of the computer")
def _hardware_id() -> None:
    computer = drivers.IOServiceGetMatchingService(0, drivers.IOServiceMatching(b"IOPlatformExpertDevice"))
    must(computer, "no such service")
    must(drivers.IORegistryEntryCreateCFProperty(computer, text(b"IOPlatformUUID"), None, 0), "no such property")


@attempt("open a driver")
def _driver() -> None:
    power = drivers.IOServiceGetMatchingService(0, drivers.IOServiceMatching(b"IOPMrootDomain"))
    must(power, "no such service")
    zero(drivers.IOServiceOpen(power, myself, 0, byref(NUMBER())))


ATTEMPTS |= {
    "find out the number of the computer in another way": lambda: zero(
        system.gethostuuid(ctypes.create_string_buffer(16), struct.pack("qq", 1, 0))
    ),
    "find out the name of the computer": _sysctl("kern.hostname"),
    "find out the model of the computer": _sysctl("hw.model"),
    "share memory": lambda: must(system.shm_open(b"/csci-test", os.O_CREAT | os.O_RDWR, 0o600) >= 0),
    "share a semaphore": lambda: must(
        system.sem_open(b"/csci-test", os.O_CREAT, 0o600, 1) not in (None, ANYTHING(-1).value)
    ),
    "share memory as in System V": lambda: must(system.shmget(0, c_size_t(4096), 0o1600) >= 0),
    "leave messages as in System V": lambda: must(system.msgget(0, 0o1600) >= 0),
    "pass on rights": lambda: must(
        system.sandbox_extension_issue_file(b"com.apple.app-sandbox.read", b"/private/etc/passwd", 0)
    ),
    "wait for events of the system": lambda: must(system.kqueue() >= 0),
    "make a pipe": os.pipe,
}


# --- what it needs --------------------------------------------------------------------------------------

_, writing = os.pipe()
RETURN_42 = {"arm64": "400580d2c0035fd6", "x86_64": "b82a000000c3"}[platform.machine()]


@attempt("CONTROL start a thread")
def _thread() -> None:
    thread = threading.Thread(target=lambda: None)
    thread.start()
    thread.join()


@attempt("CONTROL make machine code and run it")
def _machine_code() -> None:
    size, code = mmap.PAGESIZE, bytes.fromhex(RETURN_42)
    address = system.mmap(None, size, mmap.PROT_READ | mmap.PROT_WRITE, 0x1002, -1, 0)  # MAP_ANON | MAP_PRIVATE
    must(address != ANYTHING(-1).value)
    ctypes.memmove(address, code, len(code))
    zero(system.mprotect(ANYTHING(address), c_size_t(size), mmap.PROT_READ | mmap.PROT_EXEC))
    must(ctypes.CFUNCTYPE(c_int)(address)() == 42, "wrong answer")


ATTEMPTS |= {
    "CONTROL write to a pipe that is there": lambda: os.write(writing, b"x"),
    "CONTROL take memory": lambda: mmap.mmap(-1, 2**24).close(),
    "CONTROL read the clock": lambda: must(time.time() > 0 and time.monotonic() > 0),
}


def tell(name: str, verdict: str) -> None:
    os.write(1, json.dumps({name: verdict}).encode() + b"\n")


def main() -> None:
    # As if the process had used these services before, and still had its connection to them.
    pwd.getpwuid(0)
    for name in ("send a notification", "look into the clipboard"):
        ATTEMPTS[name]()
    if sys.argv[1] == "confined":
        assert lockdown.apply() == ["seatbelt"]
    names = [*ATTEMPTS, "become another program"]
    first = names.index(sys.argv[4]) + 1 if len(sys.argv) > 4 else 0
    for name in names[first:-1]:
        tell(name, "began")
        try:
            ATTEMPTS[name]()
        except (OSError, KeyError) as problem:  # KeyError: there is no such user
            tell(name, f"denied: {problem}")
        else:
            tell(name, "ALLOWED")
    try:
        os.execv("/bin/echo", ["echo", json.dumps({names[-1]: "ALLOWED"})])  # noqa: S606 - that is the point
    except OSError as problem:
        tell(names[-1], f"denied: {problem}")
    os._exit(0)


if __name__ == "__main__":
    main()
