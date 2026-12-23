"""Build WebAssembly kernels from C, reproducibly.

Uses the Zig toolchain's C compiler from PyPI (``pip install 'citizen-scientific[kernels]'``), so nobody has to set up
a cross-compiler. The compiler version is pinned and paths are kept out of the binary: the same source gives the same
bytes, hence the same kernel digest, on every machine. That lets a volunteer or reviewer rebuild a kernel and check
that the published source really is what is being run.

Any other toolchain that targets ``wasm32-wasip1`` works too: Rust, Go (``GOOS=wasip1``), or CPython itself.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from collections.abc import Sequence
from importlib import metadata, resources
from pathlib import Path
from typing import Final

COMPILER_VERSION: Final = "0.17.1"

FLAGS: Final = (
    "--target=wasm32-wasi",
    "-std=gnu11",
    "-O2",
    "-s",
    "-Wall",
    "-Wextra",
    # This compiler removes every assert() from optimised code. A checker that is made of them would accept anything.
    "-UNDEBUG",
    # Zig places the stack first in memory, so overflowing it is an out-of-bounds access that traps instead of silently
    # overwriting the kernel's data. tests/test_kernels.py checks that this stays true.
    "-Wl,-z,stack-size=1048576",
)


class BuildError(RuntimeError):
    """The kernel could not be built."""


def build(sources: Sequence[Path], output: Path, extra_flags: Sequence[str] = ()) -> str:
    """Compile C ``sources`` into the kernel ``output``. Returns the compiler's warnings, which are worth reading."""
    try:
        installed = metadata.version("ziglang")
    except metadata.PackageNotFoundError as exc:
        raise BuildError(
            "the kernel compiler is not installed; run: pip install 'citizen-scientific[kernels]'"
        ) from exc
    if installed != COMPILER_VERSION:
        raise BuildError(f"ziglang {COMPILER_VERSION} is required for reproducible kernels, found {installed}")
    if not sources:
        raise BuildError("no source files given")
    for source in sources:
        if not source.is_file():
            raise BuildError(f"{source} does not exist")
        if output.exists() and output.samefile(source):
            raise BuildError(f"{output} is one of the source files. Name another one for the kernel")
    # Compile from inside the source directory with relative names, so absolute paths cannot reach the output.
    root = sources[0].resolve().parent
    try:
        relative = [str(source.resolve().relative_to(root)) for source in sources]
    except ValueError as exc:
        raise BuildError("all source files must live in or below the first one's directory") from exc
    with tempfile.TemporaryDirectory(prefix="csci-build-") as scratch:
        built = Path(scratch) / "kernel.wasm"
        header = Path(scratch) / "csci_checked_alloc.h"
        header.write_bytes(resources.files("csci").joinpath("include", header.name).read_bytes())
        compiler = [sys.executable, "-m", "ziglang", "cc", *FLAGS, "-include", str(header)]
        command = [*compiler, *extra_flags, "-o", str(built), *relative, "-lm"]
        result = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
        if result.returncode != 0 or not built.exists():
            raise BuildError(result.stderr.strip() or f"compiler exited with status {result.returncode}")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(built.read_bytes())
        return result.stderr.strip()
