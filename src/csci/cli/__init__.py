"""The ``csci`` command.

Every command is a function from parsed arguments and a console to an exit status. Errors that the user can do something
about are explained here, once for all of them. Everything else is a bug and shows its traceback.
"""

from __future__ import annotations

import io
import os
import sys
from collections.abc import Sequence

from csci.cli.console import Console
from csci.cli.errors import EXPLAINED, INTERRUPTED, TROUBLE, CliError, explain
from csci.cli.parser import build_parser
from csci.cli.signals import TERMINATE, handling, raise_interrupt


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command and return its exit status."""
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="replace")  # somebody's name may not exist in this terminal's character set
    try:
        status = _run(list(sys.argv[1:] if argv is None else argv))
        sys.stdout.flush()
        return status
    except BrokenPipeError:
        # Whoever was reading, such as `head`, has seen enough. Python would complain when it flushes the rest at exit.
        nowhere = os.open(os.devnull, os.O_WRONLY)
        for stream in (sys.stdout, sys.stderr):
            os.dup2(nowhere, stream.fileno())
        return TROUBLE


def _run(arguments: list[str]) -> int:
    arguments, flags = _split_flags(arguments)
    try:
        args = build_parser().parse_args(arguments)
    except SystemExit as exc:  # argparse has printed the help or explained what is wrong
        return exc.code if isinstance(exc.code, int) else TROUBLE
    if args.command is None:
        args.group.print_help(sys.stderr)
        return TROUBLE
    args.flags = flags
    console = Console()
    try:
        with handling(TERMINATE, raise_interrupt):
            return int(args.command(args, console))
    except KeyboardInterrupt:
        console.note("Interrupted.")
        return INTERRUPTED
    except BrokenPipeError:
        raise  # an OSError like others, but nobody is left to explain it to
    except EXPLAINED as exc:
        console.fail(explain(exc))
        return exc.status if isinstance(exc, CliError) else TROUBLE
    finally:
        console.end_progress()


def _split_flags(arguments: list[str]) -> tuple[list[str], list[str]]:
    """Set aside what ``csci kernel build`` passes on to the compiler. argparse would take it for more source files."""
    if arguments[:2] == ["kernel", "build"] and "--" in arguments:
        cut = arguments.index("--")
        return arguments[:cut], arguments[cut + 1 :]
    return arguments, []


__all__ = ["main"]
