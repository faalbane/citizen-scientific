"""How commands print.

Answers go to standard output, so that they can be piped. Progress, warnings and errors go to standard error.

Much of what is shown was written by strangers: hubs, volunteers, kernels. So control characters are removed here, in one
place, and one call prints one line. No text can colour, erase or imitate the lines around it.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sys
import textwrap
import threading
import time
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any, Final, Literal, TextIO

from csci.text import blanked

Style = Literal["plain", "bold", "red", "green", "yellow"]
_CODES: Final[dict[Style, str]] = {"bold": "1", "red": "31", "green": "32", "yellow": "33"}

MAX_WIDTH: Final = 100
# Often enough to look alive on a terminal, and seldom enough not to fill a log file.
_TERMINAL_SECONDS: Final = 0.1
_LOG_SECONDS: Final = 10.0


def clean(text: str) -> str:
    """``text`` as one line that a terminal shows and does not obey."""
    return blanked(text)


class PlainFormatter(logging.Formatter):
    """Log messages quote strangers as well: paths they asked for, errors of programs they wrote."""

    def format(self, record: logging.LogRecord) -> str:
        return "\n".join(clean(line) for line in super().format(record).split("\n"))


class JsonFormatter(logging.Formatter):
    """One JSON object on one line for every message, for programs that collect logs.

    Whatever a message gets as ``extra`` becomes a field of its own. Everything beyond ASCII is escaped.
    """

    _USUAL: Final = frozenset(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {
        "message",
        "asctime",
        "taskName",
    }

    def format(self, record: logging.LogRecord) -> str:
        written = datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds")
        line = {
            "time": written.replace("+00:00", "Z"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
            **{name: value for name, value in record.__dict__.items() if name not in self._USUAL},
        }
        if record.exc_info:
            line["exception"] = self.formatException(record.exc_info)
        return json.dumps(line, default=str)


@contextmanager
def logging_to_stderr(
    level: int, layout: str | logging.Formatter = "%(message)s", *, also: Sequence[str] = ()
) -> Iterator[None]:
    """Show csci's own log messages from ``level`` on while the block runs, and those of the loggers ``also``."""
    handler = logging.StreamHandler()
    handler.setFormatter(PlainFormatter(layout) if isinstance(layout, str) else layout)
    loggers = [logging.getLogger(name) for name in ("csci", *also)]
    before = [(logger, logger.handlers, logger.level, logger.propagate) for logger in loggers]
    for logger in loggers:  # only here, or some messages would come twice, and in two formats
        logger.handlers, logger.propagate = [handler], False
        logger.setLevel(level)
    try:
        yield
    finally:
        for logger, handlers, earlier, propagate in before:
            logger.handlers, logger.level, logger.propagate = handlers, earlier, propagate


class Console:
    """Where one command writes. May be used from several threads."""

    def __init__(self) -> None:
        self.may_lose_lines = False  # if one cannot be written, carry on without it
        self._out, self._err = sys.stdout, sys.stderr
        self._terminal = self._out.isatty() and self._err.isatty()
        self._colour = (
            self._terminal
            and sys.platform != "win32"
            and not os.environ.get("NO_COLOR")
            and os.environ.get("TERM") != "dumb"
        )
        self._lock = threading.Lock()
        self._progress_length = 0
        self._progress_at = time.monotonic()

    # --- the answer ------------------------------------------------------------------------------------

    def say(self, line: str = "", style: Style = "plain") -> None:
        """Print one line of the answer."""
        self._write(self._out, line, style)

    def explain(self, text: str, style: Style = "plain") -> None:
        """Print one paragraph of the answer, broken into lines on a terminal and left alone elsewhere."""
        for line in self._wrapped(text):
            self.say(line, style)

    def block(self, text: str, indent: str = "  ") -> None:
        """Print text of several lines, such as the output of a kernel."""
        for line in text.expandtabs(4).splitlines():
            self.say(indent + line)

    def table(self, rows: Iterable[Sequence[str]], *, indent: str = "") -> None:
        """Print rows whose cells line up."""
        cells = [[clean(cell) for cell in row] for row in rows]
        widths = [max(map(len, column)) for column in zip(*cells, strict=True)]
        for row in cells:
            self.say((indent + "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True))).rstrip())

    def json(self, value: Any) -> None:
        """Print a JSON document. Everything beyond ASCII is escaped, so it is safe to look at as well."""
        with self._lock:
            self._clear_progress()
            self._out.write(json.dumps(value, indent=2) + "\n")
            self._out.flush()

    # --- everything around it --------------------------------------------------------------------------

    def note(self, line: str = "", style: Style = "plain") -> None:
        """Print one line that is not part of the answer."""
        self._write(self._err, line, style)

    def warn(self, text: str) -> None:
        for line in self._wrapped(f"Warning: {text}"):
            self.note(line, "yellow")

    def fail(self, message: str) -> None:
        """Say why the command ends here. ``message`` may have several lines, for example from a compiler."""
        first, *more = message.splitlines() or [""]
        for line in self._wrapped(f"csci: {first}"):
            self.note(line, "red")
        for line in more:
            self.note(line)

    def progress(self, text: str) -> None:
        """Say what is going on. A terminal always shows the latest state; a log file gets a line if it takes long."""
        with self._lock:
            now = time.monotonic()
            if now - self._progress_at < (_TERMINAL_SECONDS if self._terminal else _LOG_SECONDS):
                return
            self._progress_at = now
            line = clean(text)
            if self._terminal:
                line = line[: shutil.get_terminal_size().columns - 1]
                self._err.write("\r" + line.ljust(self._progress_length))
                self._progress_length = len(line)
            else:
                self._err.write(line + "\n")
            self._err.flush()

    def end_progress(self) -> None:
        with self._lock:
            self._clear_progress()
            self._progress_at = time.monotonic()

    def confirm(self, question: str) -> bool:
        """Ask a yes-or-no question. No answer, for example because nobody is there, means no."""
        self.end_progress()
        try:
            return input(f"{clean(question)} [y/N] ").strip().lower() in {"y", "yes"}
        except EOFError:
            self.say()
            return False

    # --- plumbing --------------------------------------------------------------------------------------

    def _wrapped(self, text: str) -> list[str]:
        text = clean(text)
        if not self._terminal:
            return [text]
        width = min(shutil.get_terminal_size().columns, MAX_WIDTH)
        return textwrap.wrap(text, width, break_long_words=False, break_on_hyphens=False) or [""]

    def _write(self, stream: TextIO, line: str, style: Style) -> None:
        line = clean(line)
        if self._colour and style in _CODES:
            line = f"\x1b[{_CODES[style]}m{line}\x1b[0m"
        with self._lock:
            try:
                self._clear_progress()
                stream.write(line + "\n")
                stream.flush()
            except OSError:
                if not self.may_lose_lines:
                    raise

    def _clear_progress(self) -> None:
        if self._progress_length:
            self._err.write("\r" + " " * self._progress_length + "\r")
            self._err.flush()
            self._progress_length = 0
