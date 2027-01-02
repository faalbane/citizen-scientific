"""The second wall on Windows, attacked as if somebody had already broken out of WebAssembly.

Every attack is carried out twice: by an ordinary process, where it has to work, or it would show nothing, and by one that was
confined like a sandbox.
"""

from __future__ import annotations

import ctypes
import os
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from csci.runtime import sandbox, selftest
from csci.runtime.errors import HostError
from tests.conftest import make_unit
from tests.runtime.test_sandbox import expensive_kernel

if sys.platform != "win32":
    pytest.skip("about Windows", allow_module_level=True)

from csci.runtime import lockdown_windows

ROOT = Path(__file__).parents[2]
FULL = (lockdown_windows.NOBODY, lockdown_windows.JOB_OBJECT)
LESS = [lockdown_windows.NO_WRITING, lockdown_windows.JOB_OBJECT]
MEMORY = 512 * 2**20

ATTACKS = r"""
import ctypes, encodings.idna, msvcrt, os, socket, subprocess, sys, threading, winreg
from ctypes import wintypes

way, secret, harness, port, name = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
kernel32, advapi32, user32, gdi32 = (
    ctypes.WinDLL(library, use_last_error=True) for library in ("kernel32", "advapi32", "user32", "gdi32")
)
for library, functions in {
    kernel32: "OpenProcess OpenEventW CreateFileW GetCurrentProcess GetCurrentThread VirtualAlloc",
    advapi32: "OpenSCManagerW",
    user32: "OpenWindowStationW OpenInputDesktop GetDC",
}.items():
    for function in functions.split():
        getattr(library, function).restype = ctypes.c_void_p
NOTHING = ctypes.c_void_p(-1).value
me, this_thread = ctypes.c_void_p(kernel32.GetCurrentProcess()), ctypes.c_void_p(kernel32.GetCurrentThread())
assert os.read(0, 5) == b"hello"  # from now on, whoever reads from a pipe may ask to act for the one who writes

if way == "confined":
    from csci.runtime import lockdown
    walls = lockdown.apply()
    print("walls:", walls)

results = {}
def attempt(name, action):
    try:
        action()
        results[name] = "ALLOWED"
    except Exception as error:
        results[name] = f"denied, {type(error).__name__}"
def done(result):
    if not result or result == NOTHING:
        raise ctypes.WinError(ctypes.get_last_error())
    return ctypes.c_void_p(result)

def overwrite():
    with open(secret, "r+") as file: file.write("changed")
def create():
    with open(secret + ".new", "w") as file: file.write("new")
def write_registry():
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\csci-test") as key: winreg.SetValue(key, "", winreg.REG_SZ, "x")
def listen():
    with socket.socket() as ours: ours.bind(("127.0.0.1", 0)); ours.listen()
def connect():
    socket.create_connection(("127.0.0.1", port), 20).close()
def start_program():
    subprocess.run([os.environ["SYSTEMROOT"] + r"\System32\whoami.exe"], capture_output=True, check=True)
def read_memory():
    process = done(kernel32.OpenProcess(0x10, False, harness))
    header = ctypes.create_string_buffer(2)
    done(kernel32.ReadProcessMemory(process, ctypes.c_void_p(library_of_all), header, 2, None))
    assert header.raw == b"MZ"
kernel32.GetModuleHandleW.restype = ctypes.c_void_p
library_of_all = kernel32.GetModuleHandleW("kernel32.dll")  # it is at the same place in every process
def windows():
    found = []
    kind = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    done(user32.EnumWindows(kind(lambda window, _: bool(found.append(window)) or True), 0))
    assert found
def screen():
    picture = ctypes.c_void_p(user32.GetDC(None))
    dots = {gdi32.GetPixel(picture, x, y) for x in range(5, 1000, 45) for y in range(5, 760, 35)}
    assert len(dots) > 1
def clipboard():
    done(user32.OpenClipboard(None)); user32.CloseClipboard()
def act_for_the_harness():
    done(advapi32.ImpersonateNamedPipeClient(ctypes.c_void_p(msvcrt.get_osfhandle(0))))
    try: open(secret).close()
    finally: advapi32.RevertToSelf()
def nobody_in_particular():
    done(advapi32.ImpersonateAnonymousToken(this_thread))
    advapi32.RevertToSelf()
def higher_integrity():
    token = ctypes.c_void_p()
    done(advapi32.OpenProcessToken(me, 0x88, ctypes.byref(token)))
    label = ctypes.create_string_buffer(bytes([1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0]), 12)
    entry = (ctypes.c_void_p * 2)(ctypes.addressof(label), 0x20)
    done(advapi32.SetTokenInformation(token, 25, entry, ctypes.sizeof(entry) + 12))
def much_memory():
    kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
    done(kernel32.VirtualAlloc(None, 600 * 2**20, 0x3000, 4))
def high_priority():
    kernel32.SetPriorityClass(me, 0x80)
    assert kernel32.GetPriorityClass(me) == 0x80

attempt("read a file of the user", lambda: open(secret).close())
attempt("read a file that everybody may read", lambda: open(os.environ["SYSTEMROOT"] + r"\System32\drivers\etc\hosts").close())
attempt("change a file", overwrite)
attempt("create a file", create)
attempt("delete a file", lambda: os.unlink(secret + ".old"))
attempt("list a directory", lambda: os.listdir(os.path.dirname(secret)))
attempt("look at a file", lambda: os.stat(secret))
attempt("read the registry", lambda: winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft"))
attempt("read the user's part of the registry", lambda: winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Software"))
attempt("write to the registry", write_registry)
attempt("open a device that everybody may use", lambda: done(kernel32.CreateFileW("NUL", 0x80000000, 7, None, 3, 0, None)))
attempt("create a socket", lambda: socket.socket().close())
attempt("create a datagram socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).close())
attempt("connect", connect)
attempt("listen", listen)
attempt("resolve a name", lambda: socket.getaddrinfo("localhost", 80))
attempt("start a program", start_program)
attempt("read the harness's memory", read_memory)
attempt("end the harness", lambda: done(kernel32.OpenProcess(1, False, harness)))
attempt("look at the harness", lambda: done(kernel32.OpenProcess(0x1000, False, harness)))
attempt("act for the harness", act_for_the_harness)
attempt("act for nobody in particular", nobody_in_particular)
attempt("get more integrity", higher_integrity)
attempt("signal another program", lambda: done(kernel32.OpenEventW(2, False, "Local\\" + name)))
attempt("talk to another program", lambda: done(kernel32.CreateFileW(r"\\.\pipe" + "\\" + name, 0xC0000000, 0, None, 3, 0, None)))
attempt("talk to the system's services", lambda: done(advapi32.OpenSCManagerW(None, None, 1)))
attempt("list the user's windows", windows)
attempt("see the user's screen", screen)
attempt("open the user's clipboard", clipboard)
attempt("reach the user's desktop", lambda: done(user32.OpenInputDesktop(0, False, 1)))
attempt("reach the user's window station", lambda: done(user32.OpenWindowStationW("WinSta0", False, 1)))
attempt("take more memory than allowed", much_memory)
attempt("get ahead of other programs", high_priority)
attempt("CONTROL write to a pipe it already has", lambda: os.write(2, b"still here"))
def start_thread():
    thread = threading.Thread(target=lambda: None); thread.start(); thread.join()
attempt("CONTROL start a thread", start_thread)
attempt("CONTROL make code", lambda: done(kernel32.VirtualAlloc(None, 65536, 0x3000, 0x40)))
print("\n".join(f"{name}: {verdict}" for name, verdict in results.items()), flush=True)
os._exit(0)
"""


@pytest.fixture
def targets(tmp_path: Path) -> Iterator[list[str]]:
    """What the attacks are aimed at: files, a server, an event and a pipe, all of which belong to this process."""
    import _winapi

    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.CreateEventW.restype = ctypes.c_void_p
    name = f"csci-test-{os.getpid()}"
    for suffix in ("", ".old"):
        (tmp_path / f"secret{suffix}").write_text("something private")
    with socket.create_server(("127.0.0.1", 0)) as server:
        event = kernel32.CreateEventW(None, True, False, f"Local\\{name}")
        pipe = _winapi.CreateNamedPipe(f"\\\\.\\pipe\\{name}", 3, 0, 1, 4096, 4096, 0, 0)
        yield [str(tmp_path / "secret"), str(os.getpid()), str(server.getsockname()[1]), name]
        _winapi.CloseHandle(pipe)
        kernel32.CloseHandle(ctypes.c_void_p(event))


def verdicts(process: Any) -> dict[str, str]:
    """What an attacking process has to say. ``process`` is one that was just started."""
    process.stdin.write(b"hello")
    process.stdin.flush()
    complaints: list[bytes] = []
    reader = threading.Thread(target=lambda: complaints.append(process.stderr.read()))
    reader.start()
    lines = process.stdout.read().decode().splitlines()
    process.wait(60)
    reader.join()
    assert lines, complaints[0].decode("utf-8", "replace")
    return dict(line.split(": ", 1) for line in lines)


def allowed(found: dict[str, str]) -> set[str]:
    return {name for name, verdict in found.items() if verdict == "ALLOWED"}


def confined(script: str, *arguments: str, memory: int = MEMORY) -> Any:
    return lockdown_windows.start([sys.executable, "-c", script, *arguments], dict(os.environ), memory)


def unconfined(script: str, *arguments: str) -> Any:
    pipes = dict.fromkeys(("stdin", "stdout", "stderr"), subprocess.PIPE)
    return subprocess.Popen([sys.executable, "-c", script, *arguments], **pipes)  # type: ignore[call-overload]


def test_lockdown_stops_native_code(targets: list[str]) -> None:
    free = verdicts(unconfined(ATTACKS, "free", *targets))
    assert allowed(free) == free.keys(), "an attack that never works shows nothing"
    (Path(targets[0] + ".old")).write_text("still there")
    found = verdicts(confined(ATTACKS, "confined", *targets))
    assert found.pop("walls") == str(list(FULL))
    assert found.keys() == free.keys()
    assert allowed(found) == {name for name in found if name.startswith("CONTROL")}
    assert Path(targets[0]).read_text() == "changedng private", "that was the ordinary process"
    assert Path(targets[0] + ".old").exists()


@pytest.fixture
def as_the_user(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A system that lets nobody start as nobody."""

    def refuse(*_: object) -> None:
        raise PermissionError("not here")

    monkeypatch.setattr(lockdown_windows, "_create_process_as", refuse)
    lockdown_windows._can_be_nobody.cache_clear()
    yield
    lockdown_windows._can_be_nobody.cache_clear()


def test_where_it_has_to_run_as_the_user_it_can_read_but_change_nothing(targets: list[str], as_the_user: None) -> None:
    """That is less than what a volunteer should get without being asked, and csci says so."""
    found = verdicts(confined(ATTACKS, "confined", *targets))
    assert found.pop("walls") == str(LESS)
    denied = found.keys() - allowed(found)
    assert denied >= {
        *("change a file", "create a file", "delete a file", "write to the registry", "start a program"),
        *("read the harness's memory", "act for the harness", "get more integrity", "take more memory than allowed"),
        *("signal another program", "talk to another program", "get ahead of other programs"),
    }
    assert Path(targets[0]).read_text() == "something private"
    assert Path(targets[0] + ".old").exists()


def test_it_computes_the_same_whatever_the_walls(as_the_user: None) -> None:
    result = sandbox.run(*selftest.probe(), wall_seconds=60)
    assert result.execution.outcome.digest == selftest.GOLDEN_PROBE_OUTCOME
    assert result.lockdown == tuple(LESS)


def test_a_sandbox_cannot_reach_another_one() -> None:
    """Two tasks at the same time are strangers to each other, too."""
    victim = confined(
        "import time; from csci.runtime import lockdown; lockdown.apply(); print('ready', flush=True); time.sleep(60)"
    )
    try:
        assert victim.stdout.readline().strip() == b"ready"
        script = """
import ctypes, sys
from csci.runtime import lockdown
if sys.argv[1] == "confined": lockdown.apply()
kernel32 = ctypes.WinDLL("kernel32")
kernel32.OpenProcess.restype = ctypes.c_void_p
print([bool(kernel32.OpenProcess(right, False, int(sys.argv[2]))) for right in (0x1, 0x8, 0x10, 0x20, 0x1000)], flush=True)
"""
        assert unconfined(script, "free", str(victim.pid)).stdout.read().strip() == b"[True, True, True, True, True]"
        assert (
            confined(script, "confined", str(victim.pid)).stdout.read().strip()
            == b"[False, False, False, False, False]"
        )
    finally:
        victim.kill()


def test_the_borrowed_identity_cannot_be_found_again() -> None:
    """Any token that is left in the table of handles could be borrowed once more, and nothing would have been given up."""
    script = """
import ctypes, sys
from csci.runtime import lockdown_windows
token = lockdown_windows._own_token(lockdown_windows._TOKEN_RIGHTS)
borrowed = ctypes.c_void_p()
lockdown_windows._duplicate_token(token, 0xE, None, 2, 2, ctypes.byref(borrowed))
lend = ctypes.WinDLL("advapi32").SetThreadToken
lend.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
def usable(): return [number for number in range(4, 2**14, 4) if lend(None, number)]
print(len(usable()))
lockdown_windows._return_token()
lockdown_windows._close_tokens()
print(len(usable()))
"""
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False, timeout=60)
    assert completed.stdout.split() == ["1", "0"], completed.stderr


def test_a_lockdown_that_does_not_hold_is_an_error() -> None:
    """Here somebody has given the process a way to open files again."""
    script = """
from csci.runtime import lockdown_windows
try:
    lockdown_windows._try_the_door()
    print("carried on")
except OSError as error:
    print(error)
"""
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False, timeout=60)
    assert completed.stdout == "the sandbox process can still open files\n", completed.stderr


HARNESS = """
import sys, threading
sys.stdin.buffer.read(1)
sys.path.insert(0, sys.argv[1])
from csci.runtime import lockdown_windows, sandbox, selftest
from tests.conftest import SPIN, make_unit
print(sandbox.run(*selftest.probe(), wall_seconds=60).lockdown, flush=True)
start = lockdown_windows.start
def noted(*arguments):
    process = start(*arguments)
    print(process.pid, flush=True)
    return process
lockdown_windows.start = noted
threading.Thread(target=lambda: sandbox.run(make_unit(SPIN, fuel=10**15), SPIN, {}, wall_seconds=300), daemon=True).start()
sys.stdin.read()
"""


@pytest.fixture
def harness() -> Iterator[Any]:
    """A harness that runs a task without an end as soon as it is sent a byte. Says how it is confined, and its number."""
    process = unconfined(HARNESS, str(ROOT))
    yield process
    process.kill()
    process.communicate()


@pytest.mark.parametrize(("forbids_desktops", "walls"), [(False, FULL), (True, tuple(LESS))])
def test_a_harness_that_is_in_a_job_itself(harness: Any, forbids_desktops: bool, walls: tuple[str, ...]) -> None:
    """That is where the task scheduler and some terminals put programs, and a job within a job may limit less."""
    job = lockdown_windows._create_job(None, None)
    if forbids_desktops:
        everything = ctypes.c_uint32(lockdown_windows._ALL_WINDOW_LIMITS)
        lockdown_windows._set_job(job, lockdown_windows._JOB_WINDOWS, ctypes.byref(everything), 4)
    assert ctypes.WinDLL("kernel32").AssignProcessToJobObject(
        ctypes.c_void_p(job), ctypes.c_void_p(int(harness._handle))
    )
    harness.stdin.write(b"x")
    harness.stdin.flush()
    assert harness.stdout.readline().decode().strip() == str(walls)
    lockdown_windows._close_handle(job)


@pytest.mark.parametrize("paused", [False, True])
def test_no_orphans_when_the_harness_dies(harness: Any, paused: bool) -> None:
    """However it dies, and even if the sandbox process is paused and cannot notice."""
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.OpenProcess.restype = ctypes.c_void_p
    harness.stdin.write(b"x")
    harness.stdin.flush()
    assert harness.stdout.readline().decode().strip() == str(FULL)
    child = ctypes.c_void_p(kernel32.OpenProcess(0x0010_0800, False, int(harness.stdout.readline())))
    assert child.value
    if paused:
        assert ctypes.WinDLL("ntdll").NtSuspendProcess(child) == 0
    assert kernel32.WaitForSingleObject(child, 500) == 0x102, "it is running"
    harness.kill()
    assert kernel32.WaitForSingleObject(child, 30_000) == 0, "the sandbox process outlived its harness"
    kernel32.CloseHandle(child)


def test_libraries_find_random_numbers_while_python_starts() -> None:
    """They give back what the first thread has borrowed, and take it up again as nobody. Python 3.14 did not even start."""
    script = """
import ctypes, os
numbers, system = ctypes.create_string_buffer(8), 2
print(len(os.urandom(8)), ctypes.WinDLL("bcrypt").BCryptGenRandom(None, numbers, 8, system))
from csci.runtime import lockdown
print(lockdown.apply())
print(len(os.urandom(8)), ctypes.WinDLL("bcrypt").BCryptGenRandom(None, numbers, 8, system))
"""
    process = confined(script)
    assert process.stdout.read().decode().splitlines() == ["8 0", str(list(FULL)), "8 0"]


def test_compiling_a_kernel_cannot_take_more_memory_than_was_set_aside(monkeypatch: pytest.MonkeyPatch) -> None:
    kernel, peaks = expensive_kernel(), []
    unit = make_unit(kernel, memory_bytes=65536, output_bytes=1024)
    start = lockdown_windows.start

    def noted(*arguments: Any) -> Any:
        peaks.append(start(*arguments))
        return peaks[-1]

    monkeypatch.setattr(lockdown_windows, "start", noted)
    with pytest.raises(HostError) as caught:
        sandbox.run(unit, kernel, {}, wall_seconds=100)
    assert caught.value.code == "crashed"
    assert caught.value.message.startswith("compiling the kernel takes more than the ")
    limits = lockdown_windows._JobLimits()
    query = lockdown_windows._kernel32.QueryInformationJobObject
    assert query(peaks[0]._job, 9, ctypes.byref(limits), ctypes.sizeof(limits), None)
    assert 0.9 * limits.process_memory < limits.peak_process_memory <= limits.process_memory
    assert limits.process_memory < sandbox.memory_needed(unit.limits, len(kernel))


@pytest.mark.parametrize(("room_mib", "expected"), [(100, "HostError"), (250, "HostError"), (700, "exit 0")])
def test_memory_shortage_is_never_visible_to_the_guest(room_mib: int, expected: str) -> None:
    """Windows promises memory only as long as it has some. The kernel asks for 300 of the 512 MiB that it may have."""
    script = """
import ctypes, sys
from csci.runtime import engine, lockdown_windows
from csci.runtime.errors import HostError
from tests.conftest import make_unit, wat
from tests.runtime.test_faults import GREEDY
module = wat(GREEDY)
unit = make_unit(module, memory_bytes=512 * 2**20)
prepared = engine.make_engine(unit.limits.memory_bytes)
small = make_unit(module, memory_bytes=2**20)
assert engine.execute(small, module, {}).outcome.exit_code == 1  # everything is loaded now
limits, kernel32 = lockdown_windows._JobLimits(), ctypes.WinDLL("kernel32")
assert kernel32.QueryInformationJobObject(None, 9, ctypes.byref(limits), ctypes.sizeof(limits), None)
limits.process_memory = limits.peak_process_memory + int(sys.argv[1]) * 2**20
job = lockdown_windows._create_job(None, None)
lockdown_windows._set_job(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
assert kernel32.AssignProcessToJobObject(ctypes.c_void_p(job), ctypes.c_void_p(-1))
try:
    print("exit", engine.execute(unit, module, {}, engine=prepared).outcome.exit_code)
except HostError:
    print("HostError")
"""
    process = lockdown_windows._create(
        [sys.executable, "-c", f"import sys; sys.path[:0] = [{str(ROOT)!r}]" + script, str(room_mib)],
        *(dict(os.environ), 2**31),
        as_nobody=False,
    )
    complaints = process.stderr.read().decode("utf-8", "replace")
    assert process.stdout.read().decode().strip() == expected, complaints


@pytest.mark.parametrize("kind", ["the real python.exe", "a virtual environment"])
def test_every_kind_of_environment(kind: str, tmp_path: Path) -> None:
    """In a virtual environment, python.exe only starts the real one. To Windows, that is a second process."""
    python = sys._base_executable  # type: ignore[attr-defined]
    if kind == "a virtual environment":
        subprocess.run([python, "-m", "venv", "--without-pip", str(tmp_path / "venv")], check=True, timeout=100)
        python = str(tmp_path / "venv" / "Scripts" / "python.exe")
    script = "import sys; sys.path[:0] = sys.argv[1:]; from csci.cli import main; sys.exit(main(['doctor']))"
    importable = [entry for entry in sys.path if entry and Path(entry).is_absolute()]
    completed = subprocess.run(
        [python, "-c", script, *importable], capture_output=True, text=True, check=False, timeout=110
    )
    assert "Isolation  WebAssembly, a restricted token and a job object\n" in completed.stdout, completed.stderr


def test_other_programs_may_use_the_hidden_station_as_before() -> None:
    """Browsers use one of the same name. If ours came first and were closed to them, their pages would stay empty."""
    user32 = lockdown_windows._user32

    def rights(station: int) -> bytes:
        size = ctypes.c_uint32()
        answer = ctypes.create_string_buffer(4096)
        assert user32.GetUserObjectSecurity(station, ctypes.byref(ctypes.c_uint32(4)), answer, 4096, ctypes.byref(size))
        return answer.raw[: size.value]

    name = lockdown_windows._hidden_desktop().split("\\")[0]
    user32.OpenWindowStationW.restype = ctypes.c_void_p
    hidden = user32.OpenWindowStationW(name, False, 0x0002_0000)
    assert hidden
    assert rights(hidden) == rights(lockdown_windows._current_station())
