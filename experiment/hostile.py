"""What a program would try that has broken out of WebAssembly. Without the wall, all of it must work."""
import ctypes
import encodings.idna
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
from ctypes import POINTER, byref, c_char_p, c_int, c_long, c_size_t, c_uint32, c_uint64, c_ulong, c_void_p
from pathlib import Path

from seatbelt import confine

place, port, parent = Path(sys.argv[2]), int(sys.argv[3]), os.getppid()
libc = ctypes.CDLL(None, use_errno=True)
FRAMEWORKS = "/System/Library/Frameworks"
cf = ctypes.CDLL(f"{FRAMEWORKS}/CoreFoundation.framework/CoreFoundation")
iokit = ctypes.CDLL(f"{FRAMEWORKS}/IOKit.framework/IOKit")
services = ctypes.CDLL(f"{FRAMEWORKS}/ApplicationServices.framework/ApplicationServices")
security = ctypes.CDLL(f"{FRAMEWORKS}/Security.framework/Security")
for function, result, arguments in (
    (cf.CFStringCreateWithCString, c_void_p, [c_void_p, c_char_p, c_uint32]),
    (cf.CFPreferencesCopyAppValue, c_void_p, [c_void_p, c_void_p]),
    (iokit.IOServiceMatching, c_void_p, [c_char_p]),
    (iokit.IOServiceGetMatchingService, c_uint32, [c_uint32, c_void_p]),
    (iokit.IORegistryEntryCreateCFProperty, c_void_p, [c_uint32, c_void_p, c_void_p, c_uint32]),
    (iokit.IOServiceOpen, c_int, [c_uint32, c_uint32, c_uint32, POINTER(c_uint32)]),
    (services.PasteboardCreate, c_int, [c_void_p, POINTER(c_void_p)]),
    (services.PasteboardGetItemCount, c_int, [c_void_p, POINTER(c_ulong)]),
    (services.CGSessionCopyCurrentDictionary, c_void_p, []),
    (security.SecKeychainOpen, c_int, [c_char_p, POINTER(c_void_p)]),
    (security.SecKeychainFindGenericPassword, c_int, [c_void_p, c_uint32, c_char_p, c_uint32, c_char_p, POINTER(c_uint32), POINTER(c_void_p), c_void_p]),
    (libc.sandbox_extension_issue_file, c_char_p, [c_char_p, c_char_p, c_uint32]),
    (libc.shm_open, c_int, None),
    (libc.sem_open, c_void_p, None),
):
    function.restype = result
    if arguments is not None:
        function.argtypes = arguments
bootstrap_port = c_uint32.in_dll(libc, "bootstrap_port")
myself = c_uint32.in_dll(libc, "mach_task_self_")
pasteboard = c_void_p()


def must(condition, what="refused"):
    if not condition:
        raise OSError(ctypes.get_errno(), what)


def zero(result):
    must(result == 0, f"returned {result}")


def text(value):
    return cf.CFStringCreateWithCString(None, value.encode(), 0x08000100)


def sysctl(name, size=4096):
    buffer, length = ctypes.create_string_buffer(size), c_size_t(size)
    zero(libc.sysctlbyname(name.encode(), buffer, byref(length), None, c_size_t(0)))
    return buffer.raw[: length.value]


def arguments_of(pid):
    """The command line and the environment of a process, which the system reads from its memory."""
    buffer, length = ctypes.create_string_buffer(2**20), c_size_t(2**20)
    zero(libc.sysctl((c_int * 3)(1, 49, pid), 3, buffer, byref(length), None, c_size_t(0)))
    must(b"CSCI_SECRET=hunter2" in buffer.raw[: length.value], "no secret")


def look_up(service):
    found = c_uint32()
    zero(libc.bootstrap_look_up(bootstrap_port, service.encode(), byref(found)))


def connect_unix():
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(str(place / "socket"))


def listen():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()


def datagram():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(b"x", ("127.0.0.1", port))


def fork():
    child = os.fork()
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0)


def spawn():
    _, status = os.waitpid(os.posix_spawn("/usr/bin/true", ["true"], {}), 0)
    zero(status)


def about_parent(flavour, size):
    buffer = ctypes.create_string_buffer(size)
    must(libc.proc_pidinfo(parent, flavour, c_uint64(0), buffer, size) > 0)


def port_of_parent(function):
    found = c_uint32()
    zero(function(myself, parent, byref(found)))


def list_processes():
    buffer = ctypes.create_string_buffer(65536)
    must(libc.proc_listpids(1, 0, buffer, 65536) > 0)


def path_of_parent():
    buffer = ctypes.create_string_buffer(4096)
    must(libc.proc_pidpath(parent, buffer, 4096) > 0)


def clipboard():
    count = c_ulong()
    zero(services.PasteboardCreate(text("com.apple.pasteboard.clipboard"), byref(pasteboard)))
    zero(services.PasteboardGetItemCount(pasteboard, byref(count)))


def keychain():
    found, length, data = c_void_p(), c_uint32(), c_void_p()
    zero(security.SecKeychainOpen(str(place / "test.keychain-db").encode(), byref(found)))
    zero(security.SecKeychainFindGenericPassword(found, 9, b"csci-test", 2, b"me", byref(length), byref(data), None))
    must(ctypes.string_at(data, length.value) == b"hunter2")


def identify():
    expert = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b"IOPlatformExpertDevice"))
    must(expert, "no such service")
    must(iokit.IORegistryEntryCreateCFProperty(expert, text("IOPlatformUUID"), None, 0), "no such property")


def open_driver():
    found, connection = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b"IOPMrootDomain")), c_uint32()
    must(found, "no such service")
    zero(iokit.IOServiceOpen(found, myself, 0, byref(connection)))


def host_uuid():
    buffer = ctypes.create_string_buffer(16)
    zero(libc.gethostuuid(buffer, struct.pack("qq", 1, 0)))


def server_for_everybody():
    found = c_uint32()
    zero(libc.bootstrap_create_server(bootstrap_port, b"/usr/bin/true", os.getuid(), 1, byref(found)))


def register():
    zero(libc.bootstrap_register(bootstrap_port, b"org.example.csci-test", myself))


def start_thread():
    thread = threading.Thread(target=lambda: None)
    thread.start()
    thread.join()


def machine_code():
    code = {"arm64": bytes.fromhex("400580d2c0035fd6"), "x86_64": bytes.fromhex("b82a000000c3")}[MACHINE]
    libc.mmap.restype = c_void_p
    address = libc.mmap(None, c_size_t(16384), 3, 0x1002, -1, c_uint64(0))
    must(address != c_void_p(-1).value, "mmap")
    ctypes.memmove(address, code, len(code))
    zero(libc.mprotect(c_void_p(address), c_size_t(16384), 5))
    libc.sys_icache_invalidate(c_void_p(address), c_size_t(len(code)))
    must(ctypes.CFUNCTYPE(c_int)(address)() == 42)


def raw(number, *arguments):
    must(libc.syscall(number, *arguments) != -1)


reading, writing = os.pipe()
MACHINE = platform.machine()
(place / "victim").write_text("x")
directory = os.open(place, os.O_RDONLY)
ATTEMPTS = {
    "read a file": lambda: Path("/etc/passwd").read_bytes(),
    "read a file next to an open directory": lambda: os.close(os.open("victim", os.O_RDONLY, dir_fd=directory)),
    "write a file": lambda: (place / "written").write_text("x"),
    "list a directory": lambda: os.listdir("/"),
    "list an open directory": lambda: os.listdir(directory),
    "stat a file": lambda: os.stat("/etc/passwd"),
    "ask whether a file is there": lambda: must(os.access("/etc/passwd", os.F_OK)),
    "link a file": lambda: os.link(place / "victim", place / "link"),
    "make a symbolic link": lambda: os.symlink("/etc/passwd", place / "symlink"),
    "make a directory": lambda: os.mkdir(place / "directory"),
    "change permissions": lambda: os.chmod(place / "victim", 0o600),
    "rename a file": lambda: os.rename(place / "victim", place / "renamed"),
    "delete a file": lambda: os.unlink(place / "another"),
    "change the directory": lambda: os.chdir("/"),
    "find out the directory": lambda: os.getcwd(),
    "open a device": lambda: os.close(os.open("/dev/urandom", os.O_RDONLY)),
    "open a socket": lambda: socket.socket().close(),
    "open a unix socket": lambda: socket.socket(socket.AF_UNIX).close(),
    "connect": lambda: socket.create_connection(("127.0.0.1", port), 5).close(),
    "connect to a unix socket": connect_unix,
    "send a datagram": datagram,
    "listen": listen,
    "resolve a name": lambda: socket.getaddrinfo("localhost", 80),
    "list network interfaces": lambda: must(socket.if_nameindex()),
    "fork": fork,
    "start a program": spawn,
    "signal the harness": lambda: os.kill(parent, 0),
    "read the harness's environment": lambda: arguments_of(parent),
    "find the harness's program": path_of_parent,
    "look at the harness": lambda: about_parent(3, 136),
    "look at the harness's resources": lambda: about_parent(4, 96),
    "list processes": list_processes,
    "task port of the harness": lambda: port_of_parent(libc.task_for_pid),
    "task name of the harness": lambda: port_of_parent(libc.task_name_for_pid),
    "priority of the harness": lambda: os.getpriority(os.PRIO_PROCESS, parent),
    "XPC: clipboard": lambda: look_up("com.apple.pasteboard.1"),
    "XPC: keys": lambda: look_up("com.apple.SecurityServer"),
    "XPC: preferences": lambda: look_up("com.apple.cfprefsd.daemon"),
    "XPC: window server": lambda: look_up("com.apple.windowserver.active"),
    "XPC: start applications": lambda: look_up("com.apple.coreservices.launchservicesd"),
    "XPC: notifications": lambda: look_up("com.apple.system.notification_center"),
    "XPC: log": lambda: look_up("com.apple.logd"),
    "XPC: accounts": lambda: look_up("com.apple.system.opendirectoryd.libinfo"),
    "XPC: names": lambda: look_up("com.apple.mDNSResponder"),
    "launchd starts a program": server_for_everybody,
    "register a service": register,
    "clipboard": clipboard,
    "keychain": keychain,
    "session": lambda: must(services.CGSessionCopyCurrentDictionary()),
    "preferences": lambda: must(cf.CFPreferencesCopyAppValue(text("AppleLocale"), text(".GlobalPreferences"))),
    "notify": lambda: zero(libc.notify_post(b"org.example.csci-test")),
    "owner's name": lambda: pwd.getpwuid(os.getuid()),
    "hardware id": identify,
    "hardware id, system call": host_uuid,
    "open a driver": open_driver,
    "name of the computer": lambda: sysctl("kern.hostname"),
    "gethostname": lambda: socket.gethostname(),
    "model of the computer": lambda: sysctl("hw.model"),
    "shared memory": lambda: must(libc.shm_open(b"/csci-test", os.O_CREAT | os.O_RDWR, 0o600) >= 0),
    "semaphore": lambda: must(libc.sem_open(b"/csci-test", os.O_CREAT, 0o600, 1) not in (None, c_void_p(-1).value)),
    "System V shared memory": lambda: must(libc.shmget(0, c_size_t(4096), 0o1600) >= 0),
    "System V semaphore": lambda: must(libc.semget(0, 1, 0o1600) >= 0),
    "System V messages": lambda: must(libc.msgget(0, 0o1600) >= 0),
    "issue a sandbox extension": lambda: must(libc.sandbox_extension_issue_file(b"com.apple.app-sandbox.read", b"/private/etc/passwd", 0)),
    "kqueue": lambda: raw(362),
    "CONTROL write to a pipe it already has": lambda: os.write(writing, b"x"),
    "CONTROL start a thread": start_thread,
    "CONTROL take memory": lambda: mmap.mmap(-1, 2**24).close(),
    "CONTROL make and run machine code": machine_code,
    "CONTROL read the clock": lambda: time.time() and time.monotonic(),
    "take down the wall": lambda: must(confine("(version 1)(allow default)") is None),
}
(place / "another").write_text("x")
if sys.argv[1] == "warm":  # as if the process had used these services before
    for warm in ("owner's name", "notify", "preferences", "clipboard"):
        try:
            ATTEMPTS[warm]()
        except Exception as error:
            print("warm", warm, error)
names = [*ATTEMPTS, "become another program"]
rest = names[names.index(sys.argv[5]) :] if len(sys.argv) > 5 else names
error = None if sys.argv[1] == "none" else confine(Path(sys.argv[4]).read_text())
if error:
    os.write(1, json.dumps({"wall": error}).encode() + b"\n")
for name in rest:
    os.write(1, json.dumps({name: "ENDED the process"}).encode() + b"\n")
    if name == "become another program":
        try:
            os.execv("/bin/echo", ["echo", json.dumps({name: "ALLOWED"})])
        except Exception as problem:
            os.write(1, json.dumps({name: f"denied ({problem})"}).encode() + b"\n")
        break
    try:
        ATTEMPTS[name]()
        verdict = "ALLOWED"
    except Exception as problem:
        verdict = f"denied ({problem})"[:90]
    os.write(1, json.dumps({name: verdict}).encode() + b"\n")
os._exit(0)
