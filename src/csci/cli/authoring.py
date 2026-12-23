"""Commands for writing computations, all on the author's own machine: ``run`` and ``kernel build``."""

from __future__ import annotations

import argparse
import contextlib
import re
import sys
import tempfile
import time
import traceback
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, Final

from pydantic import ValidationError

from csci.blobs import BlobStore
from csci.bundle import first_problem
from csci.canonical import digest_bytes
from csci.cli.console import Console
from csci.cli.errors import BAD, FINE, CliError, explain, gist
from csci.cli.outputs import MAX_SHOWN_BYTES, OutputFile, as_text, save, show
from csci.cli.values import format_duration, format_fuel, format_size, plural, some_of
from csci.dag import GraphError, Plan
from csci.kernels import BuildError, build
from csci.loader import LoadError, load_graph, parse_params
from csci.local import NodeResult, run_graph
from csci.model import QuorumPolicy
from csci.paths import cache_dir
from csci.python import InterpreterError
from csci.runtime.sandbox import CompileCache, memory_needed
from csci.sdk import Graph
from csci.worker.platform import total_memory, usable_cores

# Shares of a limit above which csci run suggests to raise it. Fuel varies more between inputs than memory does.
HIGH_MEMORY: Final = 0.8
HIGH_FUEL: Final = 0.5
MAX_HINTS_OF_A_KIND: Final = 5

# CPython looks for these whenever it starts or imports something, which says nothing about the author's script.
_PYTHON_ROUTINE: Final = re.compile(r"(\A|/)(pybuilddir\.txt|__pycache__/.*)\Z", re.DOTALL)


# --- loading graphs -------------------------------------------------------------------------------------


def add_graph_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("graph", type=Path, metavar="GRAPH.py", help="the Python file that defines the graph")
    parser.add_argument(
        "-p",
        "--param",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="a parameter of the file's graph() function, such as limit=1e9; may be repeated",
    )


def load(args: argparse.Namespace) -> tuple[Graph, Plan]:
    """Run the user's graph file and check what comes out."""
    path: Path = args.graph
    if path.is_dir():
        raise CliError(f"{path} is a directory. Name the file that defines the graph, such as {path / 'graph.py'}.")
    try:
        with contextlib.redirect_stdout(sys.stderr):  # whatever the file prints is not this command's answer
            graph = load_graph(path, parse_params(args.param))
        return graph, graph.plan()
    except (GraphError, BuildError, InterpreterError):
        raise
    except LoadError as exc:
        if exc.__cause__ is None:
            raise
        raise _blame(path, exc.__cause__) from exc
    except Exception as exc:
        raise _blame(path, exc) from exc


def _blame(path: Path, error: BaseException) -> CliError:
    """Say which line of the user's file went wrong and why, without the parts of a traceback that are csci's own."""
    if isinstance(error, SyntaxError):
        return CliError(f"{error.filename}, line {error.lineno}: {error.msg}")
    lines = [frame.lineno for frame in traceback.extract_tb(error.__traceback__) if frame.filename == str(path)]
    where = f"{path}, line {lines[-1]}" if lines else str(path)
    if isinstance(error, ValidationError):
        return CliError(f"{where}: {first_problem(error)}")
    if isinstance(error, OSError):
        return CliError(f"{where}: {explain(error)}")
    kind = "" if type(error) is ValueError else f"{type(error).__name__}: "
    return CliError(f"{where}: {kind}{error}")


# --- csci run -------------------------------------------------------------------------------------------


def run(args: argparse.Namespace, console: Console) -> int:
    graph, plan = load(args)
    if args.output is not None:
        args.output.mkdir(parents=True, exist_ok=True)  # if this is impossible, better to know before computing
    jobs = args.jobs or _default_jobs(plan, graph)
    tell = console.note if args.json else console.say
    tell(f"{plan.manifest.title}: {plural(len(plan.order), 'task')}, {jobs} at a time")
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="csci-run-") as scratch:
        blobs = BlobStore(Path(scratch))
        for data in graph.blobs.values():
            blobs.put(data)
        cache = CompileCache(cache_dir() / "compiled")
        results = run_graph(plan, blobs, jobs=jobs, cache=cache, on_result=_task_reporter(plan, tell))
        tell(_tally(results, time.monotonic() - started))
        files = _final_files(plan, results, blobs)
        if args.output is not None:
            for path in save(blobs, files, args.output):
                tell(f"Wrote {path}")
        if args.json:
            console.json(_as_json(plan, results, files, blobs))
        else:
            if args.output is None:
                show(console, blobs, files)
            _advise(console, plan, results)
    return FINE if all(result.state == "done" for result in results.values()) else BAD


def _default_jobs(plan: Plan, graph: Graph) -> int:
    """One task per core, but no more than fit into memory together should each use all it may."""
    kernels = {name: len(graph.blobs[kernel.digest]) for name, kernel in plan.manifest.kernels.items()}
    largest = max(memory_needed(node.limits, kernels[node.kernel]) for node in plan.nodes.values())
    return max(1, min(usable_cores(), total_memory() // largest))


def _task_reporter(plan: Plan, tell: Callable[[str], None]) -> Callable[[NodeResult], None]:
    """Prints one line per finished task, and below it whatever a failed kernel had to say."""
    total = len(plan.order)
    width = min(max(map(len, plan.order)), 40)
    finished = 0

    def report(result: NodeResult) -> None:
        nonlocal finished
        finished += 1
        facts = _usage(result) if result.state == "done" else gist(result.detail)
        tell(f"[{finished:>{len(str(total))}}/{total}] {result.state:<7} {result.node:<{width}}  {facts}")
        for line in result.message.splitlines():
            tell(f"    {line}")

    return report


def _usage(result: NodeResult) -> str:
    """What a task really used, as a guide for choosing its limits."""
    used = [f"{result.wall_seconds:5.1f} s"]
    if result.hints is not None:
        used.append(f"{format_size(result.hints.peak_memory_bytes):>9}")
    used.append(f"{format_fuel(result.fuel)} fuel")
    return "  ".join(used)


def _tally(results: Mapping[str, NodeResult], seconds: float) -> str:
    states = Counter(result.state for result in results.values())
    text = f"{plural(states['done'], 'task')} done in {format_duration(seconds)}"
    if states["failed"]:
        text += f", {states['failed']:,} failed"
    if states["skipped"]:
        text += f", {states['skipped']:,} skipped because of that"
    return text


def _final_files(plan: Plan, results: Mapping[str, NodeResult], blobs: BlobStore) -> list[OutputFile]:
    """The outputs of the tasks that nothing depends on, which are the results of the computation."""
    files = []
    for task in plan.sinks:
        result = results[task]
        if result.state == "done" and result.outcome is not None:
            for name, digest in sorted(result.outcome.outputs.items()):
                files.append(OutputFile(task, name, digest, blobs.size(digest)))
    return [file for file in files if not file.is_noise]


def _as_json(
    plan: Plan, results: Mapping[str, NodeResult], files: Iterable[OutputFile], blobs: BlobStore
) -> dict[str, Any]:
    return {
        "name": plan.manifest.name,
        "title": plan.manifest.title,
        "succeeded": all(result.state == "done" for result in results.values()),
        "tasks": [
            {
                "id": result.node,
                "state": result.state,
                "detail": result.detail,
                "message": result.message,
                "seconds": round(result.wall_seconds, 3),
                "peak_memory_bytes": result.hints.peak_memory_bytes if result.hints is not None else None,
                "outcome": result.outcome.to_wire() if result.outcome is not None else None,
            }
            for result in (results[task] for task in plan.order)
        ],
        "results": [
            {
                "task": file.task,
                "name": file.name,
                "digest": file.digest,
                "size": file.size,
                "text": as_text(blobs.get(file.digest)) if file.size <= MAX_SHOWN_BYTES else None,
            }
            for file in files
        ],
        "hints": hints(plan, results),
        "warnings": guessable(plan, results),
    }


# --- advice ---------------------------------------------------------------------------------------------


def _advise(console: Console, plan: Plan, results: Mapping[str, NodeResult]) -> None:
    for hint in hints(plan, results):
        console.explain(f"Hint: {hint}")
    for warning in guessable(plan, results):
        console.warn(warning)


def hints(plan: Plan, results: Mapping[str, NodeResult]) -> list[str]:
    """What an author may want to look into before asking volunteers to compute."""
    missing: dict[str, list[str]] = defaultdict(list)
    unused: dict[str, list[str]] = defaultdict(list)
    memory: dict[str, float] = {}
    fuel: dict[str, float] = {}
    for task in plan.order:
        result = results[task]
        if result.hints is None:
            continue
        for path in result.hints.missing_files:
            if _PYTHON_ROUTINE.search(path) is None:
                missing[path].append(task)
        for path in result.hints.unused_inputs:
            unused[path].append(task)
        limits = plan.nodes[task].limits
        memory[task] = result.hints.peak_memory_bytes / limits.memory_bytes
        fuel[task] = result.fuel / limits.fuel
    return [
        *_per_file(missing, "{tasks} looked for /{path}, which does not exist."),
        *_per_file(unused, "{tasks} never opened the input /{path}."),
        *_near_limit(memory, HIGH_MEMORY, "memory", "memory_bytes"),
        *_near_limit(fuel, HIGH_FUEL, "fuel", "fuel"),
    ]


def _per_file(found: Mapping[str, list[str]], sentence: str) -> list[str]:
    lines = [sentence.format(tasks=some_of(tasks), path=path.lstrip("/")) for path, tasks in found.items()]
    if len(lines) > MAX_HINTS_OF_A_KIND:
        return [*lines[:MAX_HINTS_OF_A_KIND], f"The same goes for {len(lines) - MAX_HINTS_OF_A_KIND:,} other files."]
    return lines


def _near_limit(shares: Mapping[str, float], threshold: float, resource: str, parameter: str) -> list[str]:
    high = sorted((task for task, share in shares.items() if share > threshold), key=lambda task: -shares[task])
    if not high:
        return []
    used = f"{'up to ' if len(high) > 1 else ''}{shares[high[0]]:.0%}"
    return [
        f"{some_of(high)} used {used} of the {resource} limit. A task that reaches it fails, so leave more room with "
        f"Limits({parameter}=...)."
    ]


def guessable(plan: Plan, results: Mapping[str, NodeResult]) -> list[str]:
    """Warn about different tasks with identical outcomes.

    If "nothing found" looks the same everywhere, a volunteer can return it without having searched, and a quorum of such
    volunteers will agree.
    """
    tasks: dict[str, dict[str, str]] = defaultdict(dict)
    for task in plan.order:
        result = results[task]
        if (
            isinstance(plan.nodes[task].policy, QuorumPolicy)
            and result.state == "done"
            and result.unit is not None
            and result.outcome is not None
        ):
            tasks[result.outcome.digest].setdefault(result.unit.core_key, task)
    return [
        f"{some_of(list(alike.values()))} are different tasks with exactly the same outcome. An answer that is always the "
        'same, such as "nothing found", can be given without computing it. Let the kernel fold every case it examines into '
        "a checksum and print that as well."
        for alike in tasks.values()
        if len(alike) > 1
    ]


# --- csci kernel build ----------------------------------------------------------------------------------


def build_kernel(args: argparse.Namespace, console: Console) -> int:
    for line in build(args.sources, args.output, args.flags).splitlines():
        console.note(line)
    data = args.output.read_bytes()
    console.say(f"{args.output}  {format_size(len(data))}  {digest_bytes(data)}")
    return FINE
