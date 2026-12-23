"""Run one unit in this process and return its deterministic outcome.

This is the pure function at the centre of the project: ``(unit, files) -> outcome``. It performs no isolation
beyond WebAssembly itself; :mod:`csci.runtime.sandbox` runs it in a locked-down child process.
"""

from __future__ import annotations

import ctypes
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import cache
from importlib import metadata
from typing import Final

import wasmtime
from wasmtime import _ffi as wasmtime_ffi
from wasmtime._extern import wrap_extern

from csci.canonical import digest_bytes
from csci.model import Outcome, Reason, Unit
from csci.runtime import abi, binary
from csci.runtime.errors import HostError
from csci.runtime.vfs import Budget, FileSystem, OutputLimitExceeded
from csci.runtime.wasi import MODULE, SIGNATURES, GuestExit, GuestOutOfFuel, Wasi

# Traps whose occurrence is defined by the WebAssembly specification. Anything else is about this host.
_DETERMINISTIC_TRAPS: Final[dict[wasmtime.TrapCode, Reason]] = {
    wasmtime.TrapCode.MEMORY_OUT_OF_BOUNDS: "trap:memory_out_of_bounds",
    wasmtime.TrapCode.TABLE_OUT_OF_BOUNDS: "trap:table_out_of_bounds",
    wasmtime.TrapCode.INDIRECT_CALL_TO_NULL: "trap:indirect_call_to_null",
    wasmtime.TrapCode.BAD_SIGNATURE: "trap:bad_signature",
    wasmtime.TrapCode.INTEGER_OVERFLOW: "trap:integer_overflow",
    wasmtime.TrapCode.INTEGER_DIVISION_BY_ZERO: "trap:integer_division_by_zero",
    wasmtime.TrapCode.BAD_CONVERSION_TO_INTEGER: "trap:bad_conversion_to_integer",
    wasmtime.TrapCode.UNREACHABLE: "trap:unreachable",
}
# Messages of the store limiter, which fails for reasons fixed by the unit, unlike other instantiation errors.
_LIMITER_MESSAGES: Final = ("exceeds memory limits", "exceeds table limits", "resource limit exceeded")


@dataclass(frozen=True)
class Diagnostics:
    """Hints for kernel authors. Not evidence: never signed, never compared."""

    peak_memory_bytes: int = 0
    missing_files: tuple[str, ...] = ()  # paths the kernel tried to open that do not exist
    refused_files: tuple[str, ...] = ()  # paths it tried to create or change where it may not
    unused_inputs: tuple[str, ...] = ()  # inputs it never opened


@dataclass(frozen=True)
class Execution:
    """An outcome together with the bytes its output digests refer to."""

    outcome: Outcome
    outputs: dict[str, bytes]
    diagnostics: Diagnostics = field(default=Diagnostics(), compare=False)


class _Verdict(Exception):
    """A deterministic failure found before the guest started."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason)
        self.reason: Reason = reason


@cache
def check_engine_version() -> None:
    installed = metadata.version("wasmtime")
    if installed != abi.ENGINE_VERSION:
        raise HostError(
            "unsupported",
            f"wasmtime {abi.ENGINE_VERSION} is required for runtime {abi.RUNTIME_ID}, but {installed} is installed",
        )


def _set(config: wasmtime.Config, name: str, kind: type[ctypes.c_uint64 | ctypes.c_bool], value: int) -> None:
    """Set an engine option that the C library has and the Python binding lacks."""
    setter = getattr(wasmtime_ffi.dll, f"wasmtime_config_{name}_set")
    setter.argtypes = [ctypes.POINTER(wasmtime_ffi.wasm_config_t), kind]
    setter.restype = None
    setter(config.ptr(), value)


def make_engine(room_to_grow: int, *, parallel_compilation: bool = True) -> wasmtime.Engine:
    """The one engine configuration, for guests whose memory can grow by ``room_to_grow`` bytes at most.

    Whatever could change a result is set explicitly, so that defaults, which differ between versions and platforms, never
    matter.
    """
    config = wasmtime.Config()
    config.strategy = "cranelift"
    config.cranelift_opt_level = "speed"
    config.parallel_compilation = parallel_compilation
    config.consume_fuel = True
    # NaN bit patterns differ between CPU families; canonicalisation makes float results identical everywhere.
    config.cranelift_nan_canonicalization = True

    # The engine rejects a WASM stack larger than its async stack, and the Python binding turns that rejection into a null
    # pointer and later a crash. Raise both.
    _set(config, "async_stack_size", ctypes.c_uint64, abi.MAX_WASM_STACK)
    config.max_wasm_stack = abi.MAX_WASM_STACK

    # Reserve everything the guest may ever use before it starts. Otherwise memory.grow would fail on a computer that is
    # short of memory, the guest would see that and return a different, perfectly reproducible, wrong answer. This way the
    # shortage shows up here, as a host error.
    config.memory_reservation = 0
    config.memory_guard_size = 0
    config.memory_reservation_for_growth = room_to_grow  # on top of what the guest starts with
    _set(config, "signals_based_traps", ctypes.c_bool, False)
    # Where the operating system offers copy-on-write images, the engine uses them to initialise memory and charges no
    # fuel for it; elsewhere it copies and charges. Always copy, or Linux and macOS would never agree.
    _set(config, "memory_init_cow", ctypes.c_bool, False)

    config.wasm_multi_value = True
    config.wasm_bulk_memory = True
    config.wasm_reference_types = True
    config.wasm_simd = True

    # For references to outside objects, the engine would reserve as much memory again as the guest may use. No kernel has any
    # outside objects, because all it can import are functions of numbers.
    _set(config, "gc_support", ctypes.c_bool, False)
    config.wasm_threads = False
    config.shared_memory = False
    config.wasm_relaxed_simd = False
    config.wasm_memory64 = False
    config.wasm_multi_memory = False
    config.wasm_tail_call = False
    config.wasm_exceptions = False
    config.wasm_function_references = False
    config.wasm_gc = False
    config.wasm_stack_switching = False
    config.wasm_wide_arithmetic = False
    config.wasm_custom_page_sizes = False
    config.wasm_component_model = False
    return wasmtime.Engine(config)


def _compile(engine: wasmtime.Engine, wasm: bytes) -> wasmtime.Module:
    try:
        wasmtime.Module.validate(engine, wasm)
    except wasmtime.WasmtimeError as exc:
        raise _Verdict("invalid_module") from exc
    try:
        return wasmtime.Module(engine, binary.with_fixed_tables(wasm))
    except ValueError as exc:  # a number that is longer than allowed, which validate() does not notice
        raise _Verdict("invalid_module") from exc
    except wasmtime.WasmtimeError as exc:
        if "failed to parse WebAssembly module" in str(exc):  # nor does it know everything that the compiler refuses
            raise _Verdict("invalid_module") from exc
        raise HostError("engine", f"compilation failed: {exc}") from exc  # valid, yet this host's compiler gave up


def _check_interface(module: wasmtime.Module) -> None:
    for item in module.imports:
        signature = SIGNATURES.get(item.name or "") if item.module == MODULE else None
        if signature is None or not isinstance(item.type, wasmtime.FuncType):
            raise _Verdict("bad_import")
        params = "".join({"i32": "i", "i64": "I"}.get(str(param), "?") for param in item.type.params)
        results = [str(result) for result in item.type.results]
        if params != signature or results != ([] if item.name == "proc_exit" else ["i32"]):
            raise _Verdict("bad_import")
    exports = {item.name: item.type for item in module.exports}
    start = exports.get("_start")
    if not isinstance(start, wasmtime.FuncType) or start.params or start.results:
        raise _Verdict("bad_export")
    if not isinstance(exports.get("memory"), wasmtime.MemoryType):
        raise _Verdict("bad_export")


def _export(store: wasmtime.Store, instance: wasmtime.Instance, name: str) -> object:
    """One export by its name. The binding only offers to collect all of them, in time that grows with their square."""
    item = wasmtime_ffi.wasmtime_extern_t()
    characters = ctypes.create_string_buffer(name.encode(), len(name))
    where = (store._context(), ctypes.byref(instance._instance), characters, len(name))
    found = wasmtime_ffi.wasmtime_instance_export_get(*where, ctypes.byref(item))
    return wrap_extern(item) if found else None


def _null_page(memory: wasmtime.Memory, store: wasmtime.Store) -> bytes:
    present = bytes(memory.read(store, 0, min(abi.NULL_PAGE_BYTES, memory.data_len(store))))
    return present.ljust(abi.NULL_PAGE_BYTES, b"\0")


def _run(
    unit: Unit, files: Mapping[str, bytes], load: Callable[[wasmtime.Engine], wasmtime.Module], engine: wasmtime.Engine
) -> Execution:
    limits = unit.limits
    budget = Budget(limits.output_bytes)
    fs = FileSystem(files, budget)
    wasi = Wasi(["kernel", *unit.args], unit.env, fs, unit.random_seed)

    store = wasmtime.Store(engine)
    store.set_fuel(limits.fuel)
    store.set_limits(
        memory_size=limits.memory_bytes,
        table_elements=abi.MAX_TABLE_ELEMENTS,
        tables=abi.MAX_TABLES,
        instances=1,
        memories=1,
    )

    reason: Reason = "exit"
    exit_code: int | None = None
    fuel = 0
    memory: wasmtime.Memory | None = None
    null_page = b""
    try:
        module = load(engine)
        _check_interface(module)
        linker = wasmtime.Linker(engine)
        wasi.define(linker)
        try:
            instance = linker.instantiate(store, module)
        except wasmtime.WasmtimeError as exc:
            if any(message in str(exc) for message in _LIMITER_MESSAGES):
                raise _Verdict("memory_limit") from exc
            raise HostError("engine", f"instantiation failed: {exc}") from exc
        start, exported_memory = _export(store, instance, "_start"), _export(store, instance, "memory")
        assert isinstance(start, wasmtime.Func) and isinstance(exported_memory, wasmtime.Memory)
        memory = exported_memory
        null_page = _null_page(memory, store)
        start(store)
        exit_code, fuel = 0, limits.fuel - store.get_fuel()
    except GuestExit as exc:
        exit_code, fuel = exc.code, limits.fuel - store.get_fuel()
    except GuestOutOfFuel:
        reason, fuel = "out_of_fuel", limits.fuel
    except OutputLimitExceeded:
        reason = "output_limit"
    except _Verdict as exc:
        reason = exc.reason
    except wasmtime.Trap as exc:
        code = exc.trap_code
        if code == wasmtime.TrapCode.OUT_OF_FUEL:
            reason, fuel = "out_of_fuel", limits.fuel
        elif code == wasmtime.TrapCode.STACK_OVERFLOW:
            raise HostError("stack_overflow", "the kernel recursed deeper than this machine allows") from exc
        elif code in _DETERMINISTIC_TRAPS:
            # The engine does not flush its fuel counter before every trapping instruction, so the count is not
            # well defined here. Report zero rather than a number that merely looks precise.
            reason = _DETERMINISTIC_TRAPS[code]
        else:
            raise HostError("engine", f"unexpected trap: {exc}") from exc
    except wasmtime.WasmtimeError as exc:
        raise HostError("engine", str(exc)) from exc

    if reason == "exit" and store.get_fuel() == 0:
        # The engine checks fuel at loops and calls, so a guest can overdraw slightly and still finish.
        reason, exit_code, fuel = "out_of_fuel", None, limits.fuel
    if exit_code == 0 and memory is not None and _null_page(memory, store) != null_page:
        reason, exit_code = "null_write", None

    outputs = {"stdout": bytes(wasi.stdout), "stderr": bytes(wasi.stderr)}
    ok = exit_code == 0
    if ok:
        produced = fs.output_files()
        if produced is None:
            ok, reason, exit_code, fuel = False, "output_limit", None, 0
        else:
            outputs |= produced
    outcome = Outcome(
        status="ok" if ok else "failed",
        reason=reason,
        exit_code=exit_code,
        fuel=fuel,
        outputs={name: digest_bytes(data) for name, data in sorted(outputs.items())},
    )
    diagnostics = Diagnostics(
        peak_memory_bytes=memory.data_len(store) if memory is not None else 0,
        missing_files=tuple(wasi.missing_files),
        refused_files=tuple(wasi.refused_files),
        unused_inputs=tuple(path for path, ino in fs.inputs.items() if ino not in wasi.opened_inputs),
    )
    return Execution(outcome, outputs, diagnostics)


def precompile(engine: wasmtime.Engine, wasm: bytes) -> bytes | None:
    """Native code for ``wasm``, loadable by :func:`execute` on this machine, or None if the module is unusable."""
    try:
        return bytes(_compile(engine, wasm).serialize())
    except (_Verdict, HostError):
        return None  # execute() will find out again and report it properly


def execute(
    unit: Unit,
    wasm: bytes,
    files: Mapping[str, bytes],
    *,
    engine: wasmtime.Engine | None = None,
    compiled: bytes | None = None,
) -> Execution:
    """Run ``unit`` here and now.

    ``files`` maps every guest path in ``unit.files`` to its content. Raises :class:`HostError` when this machine
    cannot produce a verdict; every other result, including a crashing kernel, is a deterministic outcome.

    ``engine`` must come from :func:`make_engine`, for at least the room this unit's memory has to grow. ``compiled`` is
    native code from :func:`precompile` for the same module. It is *trusted*: only pass it inside a sandbox process, and
    only for the kernel it was made from.
    """
    if unit.runtime != abi.RUNTIME_ID:
        raise HostError("unsupported", f"unit needs runtime {unit.runtime!r}, this is {abi.RUNTIME_ID!r}")
    check_engine_version()
    if digest_bytes(wasm) != unit.kernel:
        raise HostError("mismatch", "kernel bytes do not match the unit's kernel digest")
    if files.keys() != unit.files.keys():
        raise HostError("mismatch", "the supplied files are not the files the unit names")
    checked = set()
    for path, data in files.items():
        claim = (id(data), unit.files[path])
        if claim not in checked and digest_bytes(data) != unit.files[path]:
            raise HostError("mismatch", f"content of {path} does not match its digest")
        checked.add(claim)  # one file may have many names

    def load(target: wasmtime.Engine) -> wasmtime.Module:
        if compiled is not None:
            try:
                return wasmtime.Module.deserialize(target, compiled)
            except wasmtime.WasmtimeError:
                pass  # made for another CPU or engine build
        return _compile(target, wasm)

    prepared = engine or make_engine(binary.room_to_grow(wasm, unit.limits.memory_bytes))
    return _on_big_stack(lambda: _run(unit, files, load, prepared))


def _on_big_stack(run: Callable[[], Execution]) -> Execution:
    """Call ``run`` on a thread whose native stack is certainly larger than the engine's own limit."""
    results: list[Execution] = []
    errors: list[BaseException] = []

    def target() -> None:
        try:
            results.append(run())
        except BaseException as exc:
            errors.append(exc)

    previous = threading.stack_size(abi.THREAD_STACK)
    try:
        thread = threading.Thread(target=target, name="csci-guest")
        thread.start()
    finally:
        threading.stack_size(previous)
    thread.join()
    if errors:
        raise errors[0]
    return results[0]
