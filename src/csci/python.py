"""Write kernels as plain Python scripts.

.. code-block:: python

    from pathlib import Path
    from csci import Graph
    from csci.python import PythonKernel

    graph = Graph("squares", title="Sum of squares")
    python = PythonKernel(graph)

    parts = [python.task(f"square-{n}", Path("square.py"), args=[n]) for n in range(10)]
    python.task("total", Path("total.py"), files={f"in/{part.id}": part.stdout for part in parts})

A script finds its arguments in ``sys.argv`` and its input files below ``/in``. It writes results below ``/out`` or
prints them, and reports failure by raising an exception or calling ``sys.exit`` with a message.

The kernel is CPython itself, compiled to WebAssembly, so scripts run in the same sandbox and are as reproducible as
any other kernel. What to expect:

* The standard library is there, except for what needs threads, processes, the network or a C library such as ``zlib``,
  ``sqlite3`` or ``ctypes``. Packages with compiled parts, NumPy among them, do not work.
* A computer that runs its first Python task compiles the interpreter, which takes about ten seconds of CPU time, and
  keeps the result. After that, a script runs about four times slower than usual.
* Random numbers are the same each time a task is repeated, but differ between tasks with other arguments, environment
  or files. Pass a seed in ``args`` if they matter.
"""

from __future__ import annotations

import contextlib
import io
import os
import zipfile
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Final

import httpx

from csci.blobs import BlobError, BlobMismatch, BlobStore
from csci.canonical import digest_bytes
from csci.model import Limits
from csci.paths import cache_dir
from csci.sdk import FileSource, Graph, Policy, Task

_PROJECT: Final = "https://github.com/brettcannon/cpython-wasi-build/releases"
RELEASE_URL: Final = f"{_PROJECT}/tag/v3.13.7"
ARCHIVE_URL: Final = f"{_PROJECT}/download/v3.13.7/python-3.13.7-wasi_sdk-24.zip"
ARCHIVE_BYTES: Final = 13_683_183
# Pinned, so that a graph describes the same units on every machine and a changed download is noticed, not run.
ARCHIVE_DIGEST: Final = "sha256:ea590e5818107bc2abcba01fd98d23f65508d80ed9cdde4e9f15caed5f5f84cb"
STDLIB_DIGEST: Final = "sha256:dd41dae0e0c7641150e55bf7421e74f85660934861a5b89b34541bd48a7f4493"

_STDLIB_FOLDER: Final = "lib/python3.13/"  # in the download
_STDLIB_PATH: Final = "lib/python313.zip"  # in the sandbox: where CPython looks when PYTHONHOME is /

# Without a fixed hash seed, sets of strings would be ordered by the sandbox's random numbers, and the output of a
# script that prints one would change along with unrelated details of the task, such as the name of an input file.
_ENVIRONMENT: Final = {"PYTHONHOME": "/", "PYTHONHASHSEED": "0"}


class InterpreterError(RuntimeError):
    """The Python interpreter could not be obtained."""


class PythonKernel:
    """Adds tasks that run Python scripts to a graph.

    The first use downloads the interpreter (14 MB) into ``CSCI_CACHE_DIR``, by default the user's cache directory.
    On a machine without network access, set ``CSCI_PYTHON_WASI_ZIP`` to the path of a copy of :data:`ARCHIVE_URL`.
    """

    def __init__(self, graph: Graph) -> None:
        interpreter, stdlib = _unpack(_archive())
        self._graph = graph
        self._stdlib = graph.blob(stdlib)
        self.kernel = graph.kernel("python", interpreter, source=RELEASE_URL)

    def task(
        self,
        id: str,
        script: Path,
        *,
        args: Sequence[str | int | float] = (),
        env: Mapping[str, str] | None = None,
        files: Mapping[str, FileSource] | None = None,
        limits: Limits | None = None,
        verify: Policy | None = None,
    ) -> Task:
        """Add a task that runs ``script``. Everything else is as in :meth:`csci.Graph.task`.

        The script is mounted in ``/script`` under its own name. Modules it imports go next to it:
        ``files={"script/helper.py": Path("helper.py")}``. The default limits are ample for getting started: the
        interpreter itself needs 20 MB of memory and 2 * 10**8 fuel. Modules are compiled anew by every task that
        imports them, which takes about 2 * 10**9 fuel for ``pathlib`` or ``json``. The default for memory is 256 MiB,
        half as much as elsewhere, so that computers with little memory can take part.
        """
        if not isinstance(script, Path):
            raise TypeError(f"the script of task {id!r} must be a pathlib.Path, not {type(script).__name__}")
        guest_path = f"script/{script.name}"
        own: dict[str, FileSource] = {_STDLIB_PATH: self._stdlib, guest_path: script}
        if any(path.removeprefix("/") in own for path in files or {}):
            raise ValueError(f"task {id!r} cannot have files of its own at {' or '.join(own)}")
        return self._graph.task(
            id,
            self.kernel,
            args=[f"/{guest_path}", *args],
            env={**_ENVIRONMENT, **(env or {})},
            files={**own, **(files or {})},
            limits=limits or Limits(memory_bytes=2**28),
            verify=verify,
        )


def _archive() -> bytes:
    """The pinned download, from a local copy, the cache or the network. Checked against its digest in every case."""
    copy = os.environ.get("CSCI_PYTHON_WASI_ZIP")
    try:
        if copy:
            with Path(copy).open("rb") as file:
                data = file.read(ARCHIVE_BYTES + 1)  # a longer file will not match the digest either
            if digest_bytes(data) != ARCHIVE_DIGEST:
                raise BlobMismatch(f"content does not match {ARCHIVE_DIGEST}")
            return data
        cache = BlobStore(cache_dir() / "python")
        with contextlib.suppress(BlobError):  # not there yet, or damaged
            return cache.get(ARCHIVE_DIGEST)
        cache.put_stream(_download(), ARCHIVE_DIGEST, ARCHIVE_BYTES)
        return cache.get(ARCHIVE_DIGEST)
    except (httpx.HTTPError, BlobError, OSError) as exc:
        raise InterpreterError(
            f"cannot get the Python interpreter from {copy or ARCHIVE_URL}: {exc}\n"
            f"To work without a network, save {ARCHIVE_URL} and set CSCI_PYTHON_WASI_ZIP to its path."
        ) from exc


def _download() -> Iterator[bytes]:
    # Take the bytes as they come. If they were decompressed on the way, a few of them could fill the memory before
    # anybody counts.
    headers = {"Accept-Encoding": "identity"}
    with httpx.stream("GET", ARCHIVE_URL, headers=headers, follow_redirects=True, timeout=60) as response:
        response.raise_for_status()
        yield from response.iter_raw()


def _unpack(archive: bytes) -> tuple[bytes, bytes]:
    """The interpreter, and its standard library as a zip archive that it can import from directly."""
    stdlib = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(archive)) as source, zipfile.ZipFile(stdlib, "w") as target:
        interpreter = source.read("python.wasm")
        for name in sorted(source.namelist()):
            if name.startswith(_STDLIB_FOLDER) and not name.endswith("/"):
                # A new ZipInfo is dated 1980 and uncompressed. The latter is a must: this interpreter has no zlib.
                entry = zipfile.ZipInfo(name.removeprefix(_STDLIB_FOLDER))
                entry.create_system = 3  # Unix, also when this runs on Windows, for identical bytes everywhere
                target.writestr(entry, source.read(name))
    if (digest := digest_bytes(stdlib.getvalue())) != STDLIB_DIGEST:
        raise InterpreterError(f"repacking the standard library gave {digest} instead of {STDLIB_DIGEST}")
    return interpreter, stdlib.getvalue()
