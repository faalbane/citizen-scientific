"""Which limits on memory does this system keep, and how fast can a process grow?"""
import ctypes
import os
import resource
import struct
import subprocess
import sys
import time
from ctypes import byref, c_int, c_size_t, c_uint32, c_uint64, c_void_p
from pathlib import Path

libc = ctypes.CDLL(None, use_errno=True)
libc.malloc.restype = c_void_p
libc.malloc.argtypes = [c_size_t]
libc.mmap.restype = c_void_p
libc.mmap.argtypes = [c_void_p, c_size_t, c_int, c_int, c_int, c_uint64]
libc.memset.argtypes = [c_void_p, c_int, c_size_t]
libc.proc_pid_rusage.argtypes = [c_int, c_int, c_void_p]
MIB = 2**20


def usage(pid):
    buffer = ctypes.create_string_buffer(512)
    if libc.proc_pid_rusage(pid, 4, buffer) != 0:
        return None
    fields = struct.unpack_from("<30Q", buffer, 16)
    return {"footprint": fields[7], "resident": fields[6], "peak": fields[19 + 11] if len(fields) > 30 else 0}


def virtual():
    info, count = (c_uint32 * 12)(), c_uint32(12)
    task = c_uint32.in_dll(libc, "mach_task_self_")
    assert libc.task_info(task, 20, info, byref(count)) == 0
    return struct.unpack_from("<Q", info)[0]


def grow(step, until, threads=1):
    done = 0
    while done < until:
        address = libc.mmap(None, step, 3, 0x1002, -1, 0)
        if address == c_void_p(-1).value:
            return done, ctypes.get_errno()
        libc.memset(address, 1, step)
        done += step
        os.write(1, f"{done // MIB}\n".encode()) if os.environ.get("TELL") else None
    return done, 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "address space":
        which = {"AS": resource.RLIMIT_AS, "DATA": resource.RLIMIT_DATA, "RSS": resource.RLIMIT_RSS}[sys.argv[2]]
        now = virtual()
        cap = now + 200 * MIB
        try:
            resource.setrlimit(which, (cap, cap))
        except (OSError, ValueError) as error:
            print(sys.argv[2], "cannot be set:", error)
            sys.exit()
        print(sys.argv[2], f"virtual {now / MIB:.0f} MiB, limit 200 MiB more:", "mmap got", grow(10 * MIB, 600 * MIB), end=" ")
        print("malloc then:", libc.malloc(50 * MIB), f"virtual now {(virtual() - now) / MIB:.0f} MiB more; raise again:", end=" ")
        try:
            resource.setrlimit(which, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
            print("YES")
        except (OSError, ValueError) as error:
            print("no,", error)
        sys.exit()
    if len(sys.argv) > 1 and sys.argv[1] == "grow":
        grow(int(sys.argv[2]) * MIB, int(sys.argv[3]) * MIB)
        print("grew to the end")
        sys.exit()
    if len(sys.argv) > 1 and sys.argv[1] == "hog":
        import threading

        workers = [threading.Thread(target=grow, args=(4 * MIB, 1500 * MIB // int(sys.argv[2]))) for _ in range(int(sys.argv[2]))]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        time.sleep(0.5)
        sys.exit()

    print("page", resource.getpagesize(), "usage of itself", usage(os.getpid()), "virtual", virtual() // MIB, flush=True)
    for name in ("AS", "DATA", "RSS"):
        print(subprocess.run([sys.executable, __file__, "address space", name], capture_output=True, text=True, check=False))
    for prefix in (["/usr/sbin/taskpolicy", "-m", "200"],):
        done = subprocess.run([*prefix, sys.executable, __file__, "grow", "10", "600"], capture_output=True, text=True, check=False, env={**os.environ, "TELL": "1"})
        print("taskpolicy", done.returncode, done.stdout.split()[-3:], done.stderr[-300:], flush=True)
    print(subprocess.run(["/usr/sbin/taskpolicy"], capture_output=True, text=True, check=False).stderr)

    started = time.perf_counter()
    for _ in range(10000):
        usage(os.getpid())
    print(f"one look takes {(time.perf_counter() - started) * 100:.2f} microseconds")
    for threads in (1, 3):
        process = subprocess.Popen([sys.executable, __file__, "hog", str(threads)])
        seen = []
        while process.poll() is None:
            now = usage(process.pid)
            if now:
                seen.append((time.perf_counter(), now["footprint"]))
            time.sleep(0.005)
        fastest = max(((b[1] - a[1]) / (b[0] - a[0]) for a, b in zip(seen, seen[10:])), default=0)
        print(f"{threads} threads: footprint up to {max(s[1] for s in seen) / MIB:.0f} MiB, fastest {fastest / 2**30:.2f} GiB/s, {len(seen)} looks", flush=True)
    print("crash reports", list((Path.home() / "Library/Logs/DiagnosticReports").glob("*"))[:10])


if __name__ == "__main__":
    main()
