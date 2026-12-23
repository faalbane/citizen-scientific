"""An in-memory file system with no trace of the host.

The guest never touches a real directory. That removes a whole class of sandbox escapes (path traversal,
symlink races) and a whole class of irreproducible results: real file systems leak modification times, inode
numbers and directory order, all of which a program can fold into its output.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Final

from csci.runtime import abi, errno

NAME_RE: Final = re.compile(rb"\A[A-Za-z0-9._+@=-]+\Z")
ROOT_INODE: Final = 1


class OutputLimitExceeded(Exception):
    """The guest wrote more than ``limits.output_bytes``. Ends the unit with a deterministic failure.

    Not reported to the guest as ENOSPC: too many programs ignore short writes, and silently truncated output
    marked "ok" is the worst thing a scientific tool can produce.
    """


class Budget:
    """Bytes the guest may keep in writable files, /tmp included, plus its stdout and stderr."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0

    def check(self, amount: int) -> None:
        if self.used + amount > self.limit:
            raise OutputLimitExceeded(f"more than {self.limit} bytes written")

    def charge(self, amount: int) -> None:
        self.check(amount)
        self.used += amount

    def release(self, amount: int) -> None:
        self.used -= amount


class File:
    __slots__ = ("_budget", "_linked", "_open", "data", "ino", "writable")

    def __init__(self, ino: int, data: bytes | bytearray, budget: Budget | None) -> None:
        self.ino = ino
        self.data = data
        self.writable = budget is not None
        self._budget = budget
        self._linked = True
        self._open = 0

    @property
    def size(self) -> int:
        return len(self.data)

    def read(self, offset: int, length: int) -> bytes:
        return bytes(self.data[offset : offset + length])

    def write(self, offset: int, data: bytes) -> None:
        """Replace what is at ``offset``, which may be the end but not beyond it."""
        assert isinstance(self.data, bytearray) and self._budget is not None and offset <= self.size
        self._budget.charge(max(offset + len(data) - self.size, 0))
        self.data[offset : offset + len(data)] = data

    def resize(self, size: int) -> None:
        assert isinstance(self.data, bytearray) and self._budget is not None
        growth = size - self.size
        if growth > 0:
            self._budget.charge(growth)  # before allocating: a sparse write must not exhaust host memory
            self.data.extend(bytes(growth))
        elif growth < 0:
            del self.data[size:]
            self._budget.release(-growth)

    def opened(self) -> None:
        self._open += 1

    def closed(self) -> None:
        self._open -= 1
        self._maybe_free()

    def unlinked(self) -> None:
        self._linked = False
        self._maybe_free()

    def _maybe_free(self) -> None:
        # POSIX semantics: an unlinked file lives, and occupies space, until its last descriptor closes.
        if not self._linked and self._open == 0 and self._budget is not None:
            self._budget.release(self.size)
            self.data = bytearray()


class Directory:
    __slots__ = ("entries", "ino", "parent", "writable")

    def __init__(self, ino: int, parent: Directory | None, writable: bool) -> None:
        self.ino = ino
        self.parent = parent
        self.writable = writable
        self.entries: dict[bytes, File | Directory] = {}


Entry = File | Directory


class FileSystem:
    """Read-only input files plus writable ``/out`` and ``/tmp``.

    ``pay`` is told how many things an operation is about to look at, before it does. It may raise to prevent that.
    """

    def __init__(self, files: Mapping[str, bytes], budget: Budget) -> None:
        self.budget = budget
        self.pay: Callable[[int], None] = lambda _: None
        self._next_ino = ROOT_INODE
        self._created = 0
        self.inputs: dict[str, int] = {}
        self.root = Directory(self._ino(), None, writable=False)
        for name in (b"out", b"tmp"):
            self.root.entries[name] = Directory(self._ino(), self.root, writable=True)
        # Sorted, so inode numbers depend only on the set of files and not on the order they arrived in.
        for path in sorted(files):
            *parents, name = path.encode("ascii").split(b"/")
            directory = self.root
            for part in parents:
                child = directory.entries.get(part)
                if child is None:
                    child = directory.entries[part] = Directory(self._ino(), directory, writable=False)
                if not isinstance(child, Directory) or child.writable:
                    raise ValueError(f"input path {path!r} collides with another entry")
                directory = child
            if name in directory.entries:
                raise ValueError(f"input path {path!r} collides with another entry")
            file = directory.entries[name] = File(self._ino(), files[path], budget=None)
            self.inputs[path] = file.ino

    def _ino(self) -> int:
        ino = self._next_ino
        self._next_ino += 1
        return ino

    # --- lookup ----------------------------------------------------------------------------------------

    def _walk(self, base: Directory, path: bytes) -> tuple[Directory, bytes | None, Entry | None, bool]:
        """Resolve ``path`` below ``base``.

        Returns (parent, final name, entry or None, must_be_directory). The name is None when the path denotes
        a directory without naming it (``.`` or ``a/..``), which cannot be created, renamed or removed.
        """
        if not path:
            raise errno.WasiError(errno.NOENT)
        if len(path) > abi.MAX_PATH_BYTES:
            raise errno.WasiError(errno.NAMETOOLONG)
        if b"\0" in path:
            raise errno.WasiError(errno.INVAL)
        if path.startswith(b"/"):
            raise errno.WasiError(errno.NOTCAPABLE)
        self.pay(path.count(b"/") + 1)
        parts = [part for part in path.split(b"/") if part not in (b"", b".")]
        must_be_directory = path.endswith((b"/", b"/.")) or path == b"."

        directory, depth = base, 0
        name: bytes | None = None
        entry: Entry | None = base
        for position, part in enumerate(parts):
            if len(part) > abi.MAX_NAME_BYTES:
                raise errno.WasiError(errno.NAMETOOLONG)
            if entry is None:
                raise errno.WasiError(errno.NOENT)
            if not isinstance(entry, Directory):
                raise errno.WasiError(errno.NOTDIR)
            directory = entry
            if part == b"..":
                depth -= 1
                # A directory descriptor is a capability for its own subtree only.
                if depth < 0 or directory.parent is None:
                    raise errno.WasiError(errno.NOTCAPABLE)
                entry, name = directory.parent, None
                if position == len(parts) - 1:
                    must_be_directory = True
            else:
                depth += 1
                entry, name = directory.entries.get(part), part
        if entry is not None and must_be_directory and not isinstance(entry, Directory):
            raise errno.WasiError(errno.NOTDIR)
        return directory, name, entry, must_be_directory

    def lookup(self, base: Directory, path: bytes) -> Entry:
        _, _, entry, _ = self._walk(base, path)
        if entry is None:
            raise errno.WasiError(errno.NOENT)
        return entry

    # --- mutation --------------------------------------------------------------------------------------

    def _check_new(self, directory: Directory, name: bytes) -> None:
        if not directory.writable:
            raise errno.WasiError(errno.ROFS)
        # Output names become part of a signed record, so keep them unambiguous on every platform.
        if not NAME_RE.match(name):
            raise errno.WasiError(errno.ILSEQ)
        if self._created >= abi.MAX_CREATED_ENTRIES:
            raise errno.WasiError(errno.NOSPC)

    def open_file(self, base: Directory, path: bytes, *, create: bool, exclusive: bool) -> tuple[Entry, bool]:
        """Find or create a file. Returns (entry, created)."""
        directory, name, entry, must_be_directory = self._walk(base, path)
        if entry is not None:
            if create and exclusive:
                raise errno.WasiError(errno.EXIST)
            return entry, False
        if not create:
            raise errno.WasiError(errno.NOENT)
        if must_be_directory or name is None:
            raise errno.WasiError(errno.ISDIR)
        self._check_new(directory, name)
        file = File(self._ino(), bytearray(), self.budget)
        directory.entries[name] = file
        self._created += 1
        return file, True

    def make_directory(self, base: Directory, path: bytes) -> None:
        directory, name, entry, _ = self._walk(base, path)
        if entry is not None:
            raise errno.WasiError(errno.EXIST)
        assert name is not None
        self._check_new(directory, name)
        directory.entries[name] = Directory(self._ino(), directory, writable=True)
        self._created += 1

    def remove_directory(self, base: Directory, path: bytes) -> None:
        directory, name, entry, _ = self._walk(base, path)
        if entry is None:
            raise errno.WasiError(errno.NOENT)
        if not isinstance(entry, Directory):
            raise errno.WasiError(errno.NOTDIR)
        if name is None:
            raise errno.WasiError(errno.INVAL)
        if not directory.writable:
            raise errno.WasiError(errno.ROFS)
        if entry.entries:
            raise errno.WasiError(errno.NOTEMPTY)
        del directory.entries[name]

    def unlink(self, base: Directory, path: bytes) -> None:
        directory, name, entry, _ = self._walk(base, path)
        if entry is None:
            raise errno.WasiError(errno.NOENT)
        if isinstance(entry, Directory):
            raise errno.WasiError(errno.ISDIR)
        assert name is not None
        if not directory.writable:
            raise errno.WasiError(errno.ROFS)
        del directory.entries[name]
        entry.unlinked()

    def rename(self, old_base: Directory, old_path: bytes, new_base: Directory, new_path: bytes) -> None:
        old_dir, old_name, old, _ = self._walk(old_base, old_path)
        new_dir, new_name, new, new_must_be_directory = self._walk(new_base, new_path)
        if old is None:
            raise errno.WasiError(errno.NOENT)
        if old_name is None or new_name is None:
            raise errno.WasiError(errno.INVAL)
        if not old_dir.writable or not new_dir.writable:
            raise errno.WasiError(errno.ROFS)
        if old is new:
            return
        if not NAME_RE.match(new_name):
            raise errno.WasiError(errno.ILSEQ)
        if isinstance(old, Directory):
            ancestor: Directory | None = new_dir
            while ancestor is not None:  # a directory cannot be moved into itself
                self.pay(1)
                if ancestor is old:
                    raise errno.WasiError(errno.INVAL)
                ancestor = ancestor.parent
            if new is not None and not isinstance(new, Directory):
                raise errno.WasiError(errno.NOTDIR)
            if new is not None and new.entries:
                raise errno.WasiError(errno.NOTEMPTY)
            old.parent = new_dir
        else:
            if isinstance(new, Directory):
                raise errno.WasiError(errno.ISDIR)
            if new_must_be_directory:
                raise errno.WasiError(errno.NOTDIR)
            if new is not None:
                new.unlinked()
        del old_dir.entries[old_name]
        new_dir.entries[new_name] = old

    # --- results ---------------------------------------------------------------------------------------

    def output_files(self) -> dict[str, bytes] | None:
        """Every file below ``/out`` as ``out/<path>``, or None if they are too many or a name is too long.

        Empty directories are not outputs. Call this once, when the guest has ended: the files are empty afterwards, so that
        their content does not take twice its space.
        """
        found: dict[str, File] = {}
        stack: list[tuple[str, Entry]] = [("out", self.root.entries[b"out"])]
        while stack:
            path, entry = stack.pop()
            if isinstance(entry, Directory):
                for name in sorted(entry.entries, reverse=True):
                    # Directories can be nested thousands deep. A path that is too long anyway need not be spelled out.
                    stack.append((f"{path}/{name.decode('ascii')}"[: abi.MAX_OUTPUT_NAME + 1], entry.entries[name]))
            elif len(path) > abi.MAX_OUTPUT_NAME or len(found) == abi.MAX_OUTPUT_FILES:
                return None
            else:
                found[path] = entry
        contents = {}
        for path, file in found.items():
            contents[path], file.data = bytes(file.data), bytearray()
        return contents
