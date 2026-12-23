"""Constants that define the runtime ABI. Changing any value here changes results.

``RUNTIME_ID`` names the exact semantics a unit was run under: the WASI behaviour implemented in this package, the
engine's version and every engine setting. It is part of every unit, hence part of every unit key. Two workers with
different runtime ids never vote on the same unit, so an upgrade can never look like a cheating worker.

Any new engine version, any changed setting and any changed WASI behaviour needs a new id, even if no golden test moves.
Fuel costs did change between engine releases that behaved identically otherwise.
"""

from __future__ import annotations

from typing import Final

ENGINE_VERSION: Final = "51.0.0"
RUNTIME_ID: Final = f"csci-wasi-1+wasmtime-{ENGINE_VERSION}"

WASM_PAGE: Final = 65536

# --- virtual clock -------------------------------------------------------------------------------------
CLOCK_EPOCH_NS: Final = 1_767_225_600 * 1_000_000_000  # 2026-01-01T00:00:00Z
CLOCK_STEP_NS: Final = 1_000_000  # every reading advances the clock by one millisecond

# --- fuel ----------------------------------------------------------------------------------------------
# WASM instructions are metered by the engine. Host calls are not, yet each costs the volunteer real time, so
# they are charged here. Without this a kernel could burn hours of someone's CPU on almost no fuel.
HOSTCALL_FUEL: Final = 10_000
HOSTCALL_FUEL_PER_ITEM: Final = 1_000  # argument, variable, buffer, event, directory entry or part of a path
HOSTCALL_FUEL_PER_BYTE: Final = 1  # read, written, or filled with zeros when a file grows
RANDOM_FUEL_PER_BYTE: Final = 32

# --- virtual file system -------------------------------------------------------------------------------
MAX_OPEN_FILES: Final = 1024
MAX_CREATED_ENTRIES: Final = 10_000
MAX_OUTPUT_FILES: Final = 1024
MAX_OUTPUT_NAME: Final = 1000  # leaves room for the prefix under which a checker sees the file
MAX_PATH_BYTES: Final = 4096
MAX_NAME_BYTES: Final = 255
MAX_IOVECS: Final = 1024
MAX_POLL_SUBSCRIPTIONS: Final = 1024
MAX_LISTED_ENTRIES: Final = 100_000  # in all directories that are being listed at the same time

# --- memory safety for scientists ----------------------------------------------------------------------
# In WebAssembly, address 0 is ordinary writable memory. A C program that ignores a failed malloc therefore does not
# crash: it quietly computes garbage, and since the garbage is deterministic, every honest volunteer agrees on it.
# Toolchains keep the first kilobyte unused, so a kernel that changed it has written through a null pointer.
NULL_PAGE_BYTES: Final = 1024

# --- engine --------------------------------------------------------------------------------------------
MAX_TABLE_ELEMENTS: Final = 1_000_000
MAX_TABLES: Final = 16
# Generous on purpose. How deep a guest can recurse before the native stack ends depends on the CPU, so running
# into this limit is a host error, never a verdict; a high limit makes that rare.
MAX_WASM_STACK: Final = 16 * 1024 * 1024
THREAD_STACK: Final = 64 * 1024 * 1024
