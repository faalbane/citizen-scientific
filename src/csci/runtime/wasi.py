"""A deterministic implementation of ``wasi_snapshot_preview1``.

Everything a guest can observe is a function of the unit: arguments, environment, files, a virtual clock and a
seeded random stream. There is deliberately no way to reach the host's files, clock, entropy or network from
here, because no code path in this module touches them.

Functions follow the WASI witx definitions and the behaviour wasi-libc, Rust's std, Go's ``wasip1`` port and
CPython rely on. Unsupported functions exist but return ``ENOTSUP``, so a module that merely links against them
still runs.
"""

from __future__ import annotations

import ctypes
import hashlib
import heapq
import struct
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any, Final

import wasmtime
from wasmtime import _ffi as wasmtime_ffi

from csci.runtime import abi, errno
from csci.runtime.errno import WasiError
from csci.runtime.vfs import Budget, Directory, Entry, File, FileSystem

MODULE: Final = "wasi_snapshot_preview1"

# One letter per parameter: i = i32, I = i64. Every function returns an i32 errno except proc_exit.
SIGNATURES: Final[Mapping[str, str]] = {
    "args_get": "ii",
    "args_sizes_get": "ii",
    "clock_res_get": "ii",
    "clock_time_get": "iIi",
    "environ_get": "ii",
    "environ_sizes_get": "ii",
    "fd_advise": "iIIi",
    "fd_allocate": "iII",
    "fd_close": "i",
    "fd_datasync": "i",
    "fd_fdstat_get": "ii",
    "fd_fdstat_set_flags": "ii",
    "fd_fdstat_set_rights": "iII",
    "fd_filestat_get": "ii",
    "fd_filestat_set_size": "iI",
    "fd_filestat_set_times": "iIIi",
    "fd_pread": "iiiIi",
    "fd_prestat_dir_name": "iii",
    "fd_prestat_get": "ii",
    "fd_pwrite": "iiiIi",
    "fd_read": "iiii",
    "fd_readdir": "iiiIi",
    "fd_renumber": "ii",
    "fd_seek": "iIii",
    "fd_sync": "i",
    "fd_tell": "ii",
    "fd_write": "iiii",
    "path_create_directory": "iii",
    "path_filestat_get": "iiiii",
    "path_filestat_set_times": "iiiiIIi",
    "path_link": "iiiiiii",
    "path_open": "iiiiiIIii",
    "path_readlink": "iiiiii",
    "path_remove_directory": "iii",
    "path_rename": "iiiiii",
    "path_symlink": "iiiii",
    "path_unlink_file": "iii",
    "poll_oneoff": "iiii",
    "proc_exit": "i",
    "proc_raise": "i",
    "random_get": "ii",
    "sched_yield": "",
    "sock_accept": "iii",
    "sock_recv": "iiiiii",
    "sock_send": "iiiii",
    "sock_shutdown": "ii",
}

_FILETYPE_UNKNOWN: Final = 0
_FILETYPE_DIRECTORY: Final = 3
_FILETYPE_REGULAR: Final = 4

_FDFLAGS_APPEND: Final = 1
_FDFLAGS_MASK: Final = 0x1F
_OFLAGS_CREAT, _OFLAGS_DIRECTORY, _OFLAGS_EXCL, _OFLAGS_TRUNC = 1, 2, 4, 8

_RIGHT_FD_READ: Final = 1 << 1
_RIGHT_FD_WRITE: Final = 1 << 6
_ALL_RIGHTS: Final = (1 << 30) - 1
# What a read-only file descriptor may never claim: datasync, write, allocate, set_size, set_times.
_WRITE_RIGHTS: Final = (1 << 0) | _RIGHT_FD_WRITE | (1 << 8) | (1 << 22) | (1 << 23)

_EVENT_CLOCK, _EVENT_FD_READ, _EVENT_FD_WRITE = 0, 1, 2
_SUBCLOCK_ABSTIME: Final = 1

_OFFSET_MAX: Final = (1 << 63) - 1
_TIME_MAX: Final = (1 << 64) - 1
_RANDOM_PORTION: Final = 1 << 16
_COPY_PORTION: Final = 1 << 20
_MAX_NOTED_FILES: Final = 20


class GuestExit(Exception):
    """The guest called ``proc_exit``."""

    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


class GuestOutOfFuel(Exception):
    """The guest could not pay for a host call."""


class _Stream:
    """stdin, stdout or stderr. Behaves like a pipe, which is what programs get when not on a terminal."""

    __slots__ = ("buffer", "readable")

    def __init__(self, buffer: bytearray | None) -> None:
        self.buffer = buffer
        self.readable = buffer is None


class _Handle:
    """An open file descriptor."""

    __slots__ = ("append", "flags", "listing", "offset", "rights", "target")

    def __init__(self, target: _Stream | Entry, rights: int, flags: int = 0) -> None:
        self.target = target
        self.rights = rights
        self.flags = flags
        self.append = bool(flags & _FDFLAGS_APPEND)
        self.offset = 0
        self.listing: list[tuple[bytes, int, int]] = []


class Wasi:
    """Host state for one guest."""

    def __init__(self, args: Sequence[str], env: Mapping[str, str], fs: FileSystem, seed: bytes) -> None:
        # For the author's eyes only, never part of an outcome: the usual reasons a kernel misbehaves.
        self.missing_files: dict[str, None] = {}
        self.refused_files: dict[str, None] = {}
        self.opened_inputs: set[int] = set()
        self._args = [arg.encode("utf-8") + b"\0" for arg in args]
        self._env = [f"{key}={env[key]}".encode() + b"\0" for key in sorted(env)]
        self._fs = fs
        self.stdout = bytearray()
        self.stderr = bytearray()
        self._fds: dict[int, _Handle] = {
            0: _Handle(_Stream(None), _RIGHT_FD_READ),
            1: _Handle(_Stream(self.stdout), _RIGHT_FD_WRITE),
            2: _Handle(_Stream(self.stderr), _RIGHT_FD_WRITE),
            3: _Handle(fs.root, _ALL_RIGHTS),
        }
        self._closed_fds: list[int] = []  # as a heap; every other number from here on was never used
        self._unused_fd = 4
        self._listed = 0  # entries in the listings of all open directories
        self._preopens = {3: b"/"}
        fs.pay = self.charge_items
        self._elapsed_ns = 0
        self._random_key = b"csci:random:v1\n" + seed
        self._random_counter = 0
        self._random_buffer = b""
        self._memory: wasmtime.Memory | None = None
        self._caller: wasmtime.Caller | None = None
        self._base = 0
        self._size = 0

    # --- plumbing --------------------------------------------------------------------------------------

    def define(self, linker: wasmtime.Linker) -> None:
        """Register every function with ``linker``."""
        i32, i64 = wasmtime.ValType.i32(), wasmtime.ValType.i64()
        for name, signature in SIGNATURES.items():
            params = [i32 if letter == "i" else i64 for letter in signature]
            results = [] if name == "proc_exit" else [i32]
            host = self._host_function(getattr(self, f"_{name}"), signature)
            linker.define_func(MODULE, name, wasmtime.FuncType(params, results), host, access_caller=True)

    def _host_function(self, method: Callable[..., int | None], signature: str) -> Callable[..., int | None]:
        # The engine hands integers over as signed. WASI defines them all as unsigned (fd_seek re-signs its offset).
        masks = tuple(0xFFFF_FFFF if letter == "i" else 0xFFFF_FFFF_FFFF_FFFF for letter in signature)

        def call(caller: wasmtime.Caller, *raw: int) -> int | None:
            self._enter(caller)
            self.charge_fuel(abi.HOSTCALL_FUEL)
            try:
                return method(*[value & mask for value, mask in zip(raw, masks, strict=True)]) or errno.SUCCESS
            except WasiError as error:
                return error.code
            finally:
                self._caller = None

        if method == self._proc_exit:

            def call_exit(caller: wasmtime.Caller, *raw: int) -> None:
                call(caller, *raw)

            return call_exit
        return call

    def _enter(self, caller: wasmtime.Caller) -> None:
        self._caller = caller
        if self._memory is None:
            memory = caller.get("memory")
            assert isinstance(memory, wasmtime.Memory)  # the engine checked the export before instantiating
            self._memory = memory
        # Re-read on every call: memory.grow can move the memory.
        pointer = ctypes.cast(self._memory.data_ptr(caller), ctypes.c_void_p).value
        self._base = pointer or 0
        self._size = self._memory.data_len(caller)

    def charge_fuel(self, amount: int) -> None:
        assert self._caller is not None
        context = self._caller._context()
        fuel = ctypes.c_uint64()
        wasmtime_ffi.wasmtime_context_get_fuel(context, ctypes.byref(fuel))
        if fuel.value < amount:
            raise GuestOutOfFuel
        wasmtime_ffi.wasmtime_context_set_fuel(context, fuel.value - amount)

    def charge_items(self, count: int) -> None:
        """Pay for looking at ``count`` things, each of which takes a moment, whatever its size."""
        self.charge_fuel(count * abi.HOSTCALL_FUEL_PER_ITEM)

    def _read(self, pointer: int, length: int) -> bytes:
        if pointer + length > self._size:
            raise WasiError(errno.FAULT)
        return ctypes.string_at(self._base + pointer, length)

    def _write(self, pointer: int, data: bytes) -> None:
        if pointer + len(data) > self._size:
            raise WasiError(errno.FAULT)
        ctypes.memmove(self._base + pointer, data, len(data))

    def _write_u32(self, pointer: int, value: int) -> None:
        self._write(pointer, struct.pack("<I", value))

    def _write_u64(self, pointer: int, value: int) -> None:
        self._write(pointer, struct.pack("<Q", value))

    def _path(self, pointer: int, length: int) -> bytes:
        if length > abi.MAX_PATH_BYTES:
            raise WasiError(errno.NAMETOOLONG)
        path = self._read(pointer, length)
        try:
            path.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WasiError(errno.ILSEQ) from exc
        return path

    def _iovecs(self, pointer: int, count: int) -> list[tuple[int, int]]:
        if count > abi.MAX_IOVECS:
            raise WasiError(errno.INVAL)
        self.charge_items(count)
        raw = self._read(pointer, count * 8)
        vectors = list(struct.iter_unpack("<II", raw))
        for address, length in vectors:
            if address + length > self._size:
                raise WasiError(errno.FAULT)
        return vectors

    # --- descriptors -----------------------------------------------------------------------------------

    def _handle(self, fd: int) -> _Handle:
        handle = self._fds.get(fd)
        if handle is None:
            raise WasiError(errno.BADF)
        return handle

    def _file(self, fd: int) -> tuple[_Handle, File]:
        handle = self._handle(fd)
        if isinstance(handle.target, Directory):
            raise WasiError(errno.ISDIR)
        if isinstance(handle.target, _Stream):
            raise WasiError(errno.SPIPE)
        return handle, handle.target

    def _directory(self, fd: int) -> Directory:
        target = self._handle(fd).target
        if not isinstance(target, Directory):
            raise WasiError(errno.NOTDIR)
        return target

    def _release(self, handle: _Handle) -> None:
        self._list(handle, [])
        if isinstance(handle.target, File):
            handle.target.closed()

    def _list(self, handle: _Handle, entries: list[tuple[bytes, int, int]]) -> None:
        """Remember what a directory contained, instead of what was remembered before."""
        self._listed += len(entries) - len(handle.listing)
        handle.listing = entries

    # --- arguments and environment ---------------------------------------------------------------------

    def _put_strings(self, strings: list[bytes], pointers: int, buffer: int) -> None:
        self.charge_items(len(strings))
        self.charge_fuel(sum(map(len, strings)) * abi.HOSTCALL_FUEL_PER_BYTE)
        for position, item in enumerate(strings):
            self._write_u32(pointers + 4 * position, buffer)
            self._write(buffer, item)
            buffer += len(item)

    def _args_get(self, pointers: int, buffer: int) -> None:
        self._put_strings(self._args, pointers, buffer)

    def _args_sizes_get(self, count: int, size: int) -> None:
        self.charge_items(len(self._args))
        self._write_u32(count, len(self._args))
        self._write_u32(size, sum(map(len, self._args)))

    def _environ_get(self, pointers: int, buffer: int) -> None:
        self._put_strings(self._env, pointers, buffer)

    def _environ_sizes_get(self, count: int, size: int) -> None:
        self.charge_items(len(self._env))
        self._write_u32(count, len(self._env))
        self._write_u32(size, sum(map(len, self._env)))

    # --- time ------------------------------------------------------------------------------------------

    def _now(self, clock: int) -> int:
        if clock > 3:
            raise WasiError(errno.INVAL)
        # Whoever sleeps for centuries reaches the last moment there is, and stays there.
        return min(self._elapsed_ns + (abi.CLOCK_EPOCH_NS if clock == 0 else 0), _TIME_MAX)

    def _clock_res_get(self, clock: int, result: int) -> None:
        self._now(clock)
        self._write_u64(result, abi.CLOCK_STEP_NS)

    def _clock_time_get(self, clock: int, _precision: int, result: int) -> None:
        now = self._now(clock)
        self._write_u64(result, now)
        # Time must move, or a program that waits for a deadline would spin forever.
        self._elapsed_ns += abi.CLOCK_STEP_NS

    def _poll_oneoff(self, subscriptions: int, events: int, count: int, result: int) -> None:
        if not 0 < count <= abi.MAX_POLL_SUBSCRIPTIONS:
            raise WasiError(errno.INVAL)
        self.charge_items(count)
        raw = self._read(subscriptions, 48 * count)
        ready: list[bytes] = []
        clocks: list[tuple[int, int]] = []  # (virtual deadline, userdata)
        for start in range(0, len(raw), 48):
            userdata, kind = struct.unpack_from("<QB", raw, start)
            if kind == _EVENT_CLOCK:
                clock, timeout, _, flags = struct.unpack_from("<IxxxxQQH", raw, start + 16)
                now = self._now(clock)
                deadline = timeout - now if flags & _SUBCLOCK_ABSTIME else timeout
                clocks.append((self._elapsed_ns + max(deadline, 0), userdata))
            elif kind in (_EVENT_FD_READ, _EVENT_FD_WRITE):
                (fd,) = struct.unpack_from("<I", raw, start + 16)
                ready.append(self._fd_event(userdata, kind, fd))
            else:
                raise WasiError(errno.INVAL)
        if not ready:
            # Nothing else can happen while the guest sleeps, so sleeping is just advancing the clock.
            self._elapsed_ns = max(self._elapsed_ns, min(deadline for deadline, _ in clocks))
        ready += [
            struct.pack("<QHB21x", userdata, errno.SUCCESS, _EVENT_CLOCK)
            for deadline, userdata in clocks
            if deadline <= self._elapsed_ns
        ]
        self._write(events, b"".join(ready))
        self._write_u32(result, len(ready))

    def _fd_event(self, userdata: int, kind: int, fd: int) -> bytes:
        handle = self._fds.get(fd)
        code, available = errno.SUCCESS, 0
        if handle is None:
            code = errno.BADF
        elif kind == _EVENT_FD_READ and isinstance(handle.target, File):
            available = max(handle.target.size - handle.offset, 0)
        return struct.pack("<QHB5xQH6x", userdata, code, kind, available, 0)

    # --- randomness ------------------------------------------------------------------------------------

    def _random_get(self, buffer: int, length: int) -> None:
        if buffer + length > self._size:
            raise WasiError(errno.FAULT)
        self.charge_fuel(length * abi.RANDOM_FUEL_PER_BYTE)
        while length:
            if not self._random_buffer:
                self._random_buffer = self._random_bytes(min(length, _RANDOM_PORTION))
            portion, self._random_buffer = self._random_buffer[:length], self._random_buffer[length:]
            self._write(buffer, portion)
            buffer += len(portion)
            length -= len(portion)

    def _random_bytes(self, wanted: int) -> bytes:
        """The next blocks of the random stream: ``wanted`` bytes, rounded up."""
        first = self._random_counter
        self._random_counter += -(-wanted // hashlib.sha256().digest_size)
        counters = range(first, self._random_counter)
        return b"".join(hashlib.sha256(self._random_key + struct.pack("<Q", counter)).digest() for counter in counters)

    # --- reading and writing ---------------------------------------------------------------------------

    def _gather(self, iovecs: int, count: int) -> tuple[int, Iterator[bytes]]:
        """How many bytes there are to write, and these bytes in portions. All at once, they would take their space again."""
        vectors = self._iovecs(iovecs, count)
        total = sum(length for _, length in vectors)
        self.charge_fuel(total * abi.HOSTCALL_FUEL_PER_BYTE)
        # The same guest bytes may be listed many times; check the budget before copying anything.
        Budget(self._fs.budget.limit).check(total)
        portions = (
            self._read(address + start, min(length - start, _COPY_PORTION))
            for address, length in vectors
            for start in range(0, length, _COPY_PORTION)
        )
        return total, portions

    def _scatter(self, file: File, offset: int, iovecs: int, count: int) -> int:
        vectors = self._iovecs(iovecs, count)
        wanted = sum(length for _, length in vectors)
        self.charge_fuel(min(wanted, max(file.size - offset, 0)) * abi.HOSTCALL_FUEL_PER_BYTE)
        done = 0
        for address, length in vectors:
            for start in range(0, length, _COPY_PORTION):  # all at once, it would take the space of the file again
                wanted = min(length - start, _COPY_PORTION)
                data = file.read(offset + done, wanted)
                self._write(address + start, data)
                done += len(data)
                if len(data) < wanted:
                    return done
        return done

    def _fd_read(self, fd: int, iovecs: int, count: int, result: int) -> None:
        handle = self._handle(fd)
        if isinstance(handle.target, _Stream):
            if not handle.target.readable:
                raise WasiError(errno.BADF)
            self._iovecs(iovecs, count)
            self._write_u32(result, 0)  # stdin is always at end of file
            return
        handle, file = self._file(fd)
        if not handle.rights & _RIGHT_FD_READ:
            raise WasiError(errno.BADF)
        done = self._scatter(file, handle.offset, iovecs, count)
        self._write_u32(result, done)
        handle.offset += done

    def _fd_pread(self, fd: int, iovecs: int, count: int, offset: int, result: int) -> None:
        handle, file = self._file(fd)
        if not handle.rights & _RIGHT_FD_READ:
            raise WasiError(errno.BADF)
        self._write_u32(result, self._scatter(file, offset, iovecs, count))

    def _fd_write(self, fd: int, iovecs: int, count: int, result: int) -> None:
        handle = self._handle(fd)
        if not handle.rights & _RIGHT_FD_WRITE:
            raise WasiError(errno.BADF)
        total, portions = self._gather(iovecs, count)
        if isinstance(handle.target, _Stream):
            assert handle.target.buffer is not None
            self._fs.budget.charge(total)
            for data in portions:
                handle.target.buffer += data
        else:
            handle, file = self._file(fd)
            offset = file.size if handle.append else handle.offset
            self._store(file, offset, total, portions)
            handle.offset = offset + total
        self._write_u32(result, total)

    def _fd_pwrite(self, fd: int, iovecs: int, count: int, offset: int, result: int) -> None:
        handle, file = self._file(fd)
        if not handle.rights & _RIGHT_FD_WRITE:
            raise WasiError(errno.BADF)
        total, portions = self._gather(iovecs, count)
        self._store(file, offset, total, portions)
        self._write_u32(result, total)

    def _store(self, file: File, offset: int, total: int, portions: Iterator[bytes]) -> None:
        if total:
            self._extend(file, offset)
            self._fs.budget.check(max(offset + total - file.size, 0))  # all of it fits, or nothing is written
            for data in portions:
                file.write(offset, data)
                offset += len(data)

    def _extend(self, file: File, size: int) -> None:
        """Make a file that is shorter than ``size`` longer, with zeros. They cost as much as writing them would."""
        growth = size - file.size
        if growth > 0:
            self._fs.budget.check(growth)
            self.charge_fuel(growth * abi.HOSTCALL_FUEL_PER_BYTE)
            file.resize(size)

    def _fd_seek(self, fd: int, delta: int, whence: int, result: int) -> None:
        handle, file = self._file(fd)
        delta = delta - (1 << 64) if delta >= 1 << 63 else delta
        if whence > 2:
            raise WasiError(errno.INVAL)
        offset = (0, handle.offset, file.size)[whence] + delta
        if not 0 <= offset <= _OFFSET_MAX:
            raise WasiError(errno.INVAL)
        handle.offset = offset
        self._write_u64(result, offset)

    def _fd_tell(self, fd: int, result: int) -> None:
        handle, _ = self._file(fd)
        self._write_u64(result, handle.offset)

    # --- descriptor metadata ---------------------------------------------------------------------------

    def _fd_close(self, fd: int) -> None:
        self._release(self._handle(fd))
        self._forget(fd)
        self._preopens.pop(fd, None)

    def _forget(self, fd: int) -> None:
        del self._fds[fd]
        heapq.heappush(self._closed_fds, fd)

    def _lowest_free_fd(self) -> int:
        if self._closed_fds:
            return heapq.heappop(self._closed_fds)
        self._unused_fd += 1
        return self._unused_fd - 1

    def _fd_renumber(self, source: int, target: int) -> None:
        moved, replaced = self._handle(source), self._handle(target)
        if source == target:
            return
        self._release(replaced)
        self._fds[target] = moved
        self._forget(source)
        self._preopens.pop(target, None)
        if source in self._preopens:
            self._preopens[target] = self._preopens.pop(source)

    def _fd_sync(self, fd: int) -> None:
        self._handle(fd)

    _fd_datasync = _fd_sync

    def _fd_advise(self, fd: int, _offset: int, _length: int, advice: int) -> None:
        self._file(fd)
        if advice > 5:
            raise WasiError(errno.INVAL)

    def _fd_allocate(self, fd: int, _offset: int, _length: int) -> None:
        self._handle(fd)
        raise WasiError(errno.NOTSUP)

    def _fd_fdstat_get(self, fd: int, result: int) -> None:
        handle = self._handle(fd)
        inheriting = _ALL_RIGHTS if isinstance(handle.target, Directory) else 0
        self._write(
            result, struct.pack("<BxHxxxxQQ", _filetype(handle.target), handle.flags, handle.rights, inheriting)
        )

    def _fd_fdstat_set_flags(self, fd: int, flags: int) -> None:
        handle = self._handle(fd)
        if flags & ~_FDFLAGS_MASK:
            raise WasiError(errno.INVAL)
        handle.flags = flags
        handle.append = bool(flags & _FDFLAGS_APPEND)

    def _fd_fdstat_set_rights(self, fd: int, base: int, _inheriting: int) -> None:
        handle = self._handle(fd)
        if base & ~handle.rights:
            raise WasiError(errno.NOTCAPABLE)
        handle.rights = base

    def _fd_filestat_get(self, fd: int, result: int) -> None:
        self._write(result, _filestat(self._handle(fd).target))

    def _fd_filestat_set_size(self, fd: int, size: int) -> None:
        handle, file = self._file(fd)
        if not handle.rights & _RIGHT_FD_WRITE or size > _OFFSET_MAX:
            raise WasiError(errno.INVAL)
        self._extend(file, size)
        file.resize(size)

    def _fd_filestat_set_times(self, fd: int, _atim: int, _mtim: int, _flags: int) -> None:
        self._handle(fd)  # accepted and ignored: every timestamp is permanently zero

    def _fd_prestat_get(self, fd: int, result: int) -> None:
        name = self._preopens.get(fd)
        if name is None:
            raise WasiError(errno.BADF)
        self._write(result, struct.pack("<BxxxI", 0, len(name)))

    def _fd_prestat_dir_name(self, fd: int, buffer: int, length: int) -> None:
        name = self._preopens.get(fd)
        if name is None:
            raise WasiError(errno.BADF)
        if length < len(name):
            raise WasiError(errno.NAMETOOLONG)
        self._write(buffer, name)

    def _fd_readdir(self, fd: int, buffer: int, length: int, cookie: int, result: int) -> None:
        handle = self._handle(fd)
        directory = self._directory(fd)
        if buffer + length > self._size:
            raise WasiError(errno.FAULT)
        if cookie == 0:
            # Snapshot at the start of an enumeration, so deleting files while listing them is well defined.
            count = 2 + len(directory.entries)
            if self._listed - len(handle.listing) + count > abi.MAX_LISTED_ENTRIES:
                raise WasiError(errno.NOMEM)
            self.charge_items(count)
            parent = directory.parent or directory
            entries: list[tuple[bytes, Entry]] = [(b".", directory), (b"..", parent)]
            entries += sorted(directory.entries.items(), key=lambda item: item[0])
            self._list(handle, [(name, entry.ino, _filetype(entry)) for name, entry in entries])
        output, returned = bytearray(), 0
        for position in range(min(cookie, len(handle.listing)), len(handle.listing)):
            name, ino, filetype = handle.listing[position]
            output += struct.pack("<QQIBxxx", position + 1, ino, len(name), filetype) + name
            returned += 1
            if len(output) >= length:
                break
        self.charge_items(returned)
        self._write(buffer, bytes(output[:length]))
        self._write_u32(result, min(len(output), length))

    # --- paths -----------------------------------------------------------------------------------------

    def _path_open(
        self,
        fd: int,
        _lookup: int,
        path: int,
        path_length: int,
        oflags: int,
        rights: int,
        _inheriting: int,
        fdflags: int,
        result: int,
    ) -> None:
        base = self._directory(fd)
        if fdflags & ~_FDFLAGS_MASK:
            raise WasiError(errno.INVAL)
        if len(self._fds) >= abi.MAX_OPEN_FILES:
            raise WasiError(errno.MFILE)
        self._read(result, 4)  # fail before creating or truncating anything
        name = self._path(path, path_length)
        try:
            entry, _ = self._fs.open_file(
                base, name, create=bool(oflags & _OFLAGS_CREAT), exclusive=bool(oflags & _OFLAGS_EXCL)
            )
        except WasiError as error:
            self._note(name, error)
            raise
        if isinstance(entry, Directory):
            if rights & _RIGHT_FD_WRITE or oflags & (_OFLAGS_CREAT | _OFLAGS_TRUNC):
                raise WasiError(errno.ISDIR)
            handle = _Handle(entry, _ALL_RIGHTS, fdflags)
        else:
            if oflags & _OFLAGS_DIRECTORY:
                raise WasiError(errno.NOTDIR)
            if not entry.writable:
                if rights & _RIGHT_FD_WRITE or oflags & _OFLAGS_TRUNC:
                    self._note(name, WasiError(errno.ROFS))
                    raise WasiError(errno.ROFS)
                rights &= ~_WRITE_RIGHTS
            if oflags & _OFLAGS_TRUNC:
                entry.resize(0)
            entry.opened()
            self.opened_inputs.add(entry.ino)
            handle = _Handle(entry, rights & _ALL_RIGHTS, fdflags)
        new_fd = self._lowest_free_fd()
        self._fds[new_fd] = handle
        self._write_u32(result, new_fd)

    def _note(self, name: bytes, error: WasiError) -> None:
        notes = {errno.NOENT: self.missing_files, errno.ROFS: self.refused_files}.get(error.code)
        if notes is not None and len(notes) < _MAX_NOTED_FILES:
            notes[name.decode("utf-8")] = None

    def _path_filestat_get(self, fd: int, _lookup: int, path: int, path_length: int, result: int) -> None:
        self._write(result, _filestat(self._fs.lookup(self._directory(fd), self._path(path, path_length))))

    def _path_filestat_set_times(
        self, fd: int, _lookup: int, path: int, path_length: int, _atim: int, _mtim: int, _flags: int
    ) -> None:
        self._fs.lookup(self._directory(fd), self._path(path, path_length))

    def _path_create_directory(self, fd: int, path: int, path_length: int) -> None:
        self._fs.make_directory(self._directory(fd), self._path(path, path_length))

    def _path_remove_directory(self, fd: int, path: int, path_length: int) -> None:
        self._fs.remove_directory(self._directory(fd), self._path(path, path_length))

    def _path_unlink_file(self, fd: int, path: int, path_length: int) -> None:
        self._fs.unlink(self._directory(fd), self._path(path, path_length))

    def _path_rename(self, old_fd: int, old: int, old_length: int, new_fd: int, new: int, new_length: int) -> None:
        old_base, new_base = self._directory(old_fd), self._directory(new_fd)
        self._fs.rename(old_base, self._path(old, old_length), new_base, self._path(new, new_length))

    def _path_readlink(
        self, fd: int, path: int, path_length: int, _buffer: int, _buffer_length: int, _result: int
    ) -> None:
        self._fs.lookup(self._directory(fd), self._path(path, path_length))
        raise WasiError(errno.INVAL)  # POSIX: not a symbolic link

    def _unsupported(self, *_: int) -> None:
        raise WasiError(errno.NOTSUP)

    _path_link = _path_symlink = _proc_raise = _unsupported

    def _not_a_socket(self, fd: int, *_: int) -> None:
        self._handle(fd)
        raise WasiError(errno.NOTSOCK)

    _sock_accept = _sock_recv = _sock_send = _sock_shutdown = _not_a_socket

    # --- process ---------------------------------------------------------------------------------------

    def _proc_exit(self, code: int) -> None:
        raise GuestExit(code)

    def _sched_yield(self) -> None:
        return None


def _filetype(target: Any) -> int:
    if isinstance(target, Directory):
        return _FILETYPE_DIRECTORY
    return _FILETYPE_REGULAR if isinstance(target, File) else _FILETYPE_UNKNOWN


def _filestat(target: _Stream | Entry) -> bytes:
    ino = 0 if isinstance(target, _Stream) else target.ino
    size = target.size if isinstance(target, File) else 0
    return struct.pack("<QQBxxxxxxxQQQQQ", 1, ino, _filetype(target), 1, size, 0, 0, 0)
