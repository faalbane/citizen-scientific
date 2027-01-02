"""What reaches a terminal, and what a file gets instead."""

from __future__ import annotations

import io
import json
import logging
import os
import struct
import subprocess
import sys
from collections.abc import Callable

import pytest

from csci.cli import console as module
from csci.cli.console import Console, JsonFormatter, clean, logging_to_stderr

HOSTILE = "a\x1b[2Jb\r\nPROVEN HERE.\x07\u202egnp.exe\u2028c"


def test_one_call_is_one_line_whatever_is_in_it(capsys: pytest.CaptureFixture[str]) -> None:
    console = Console()
    console.say(HOSTILE)
    console.explain(HOSTILE)
    console.note(HOSTILE)
    console.warn(HOSTILE)
    console.table([(HOSTILE, "x"), ("y", HOSTILE)])
    out, err = capsys.readouterr()
    assert len((out + err).split("\n")) == 7
    assert (out + err).replace("\n", "").isprintable()


def test_text_of_several_lines_keeps_its_lines_and_nothing_else(capsys: pytest.CaptureFixture[str]) -> None:
    Console().block("one\n\ttwo\x1b[31m\r\nthree")
    assert capsys.readouterr().out == "  one\n      two [31m\n  three\n"


def test_tables_line_up(capsys: pytest.CaptureFixture[str]) -> None:
    Console().table([("a", "bbb", "c"), ("aaaa", "b", "")], indent="  ")
    assert capsys.readouterr().out == "  a     bbb  c\n  aaaa  b\n"


def test_an_error_of_several_lines(capsys: pytest.CaptureFixture[str]) -> None:
    Console().fail("the compiler says:\n  x.c:1: no\n  x.c:2: never")
    assert capsys.readouterr().err == "csci: the compiler says:\n  x.c:1: no\n  x.c:2: never\n"


def test_a_log_file_hears_about_progress_only_if_it_takes_long(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 100.0
    monkeypatch.setattr(module.time, "monotonic", lambda: now)
    console = Console()
    for step in range(300):
        now = 100.0 + step / 10
        console.progress(f"step {step}")
    assert capsys.readouterr().err == "step 100\nstep 200\n"


def test_nobody_there_means_no(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def answer(text: str) -> bool:
        monkeypatch.setattr(sys, "stdin", io.StringIO(text))
        return Console().confirm("Really?")

    assert [answer(text) for text in ("y\n", "YES\n", " yes \n")] == [True] * 3
    assert [answer(text) for text in ("", "\n", "n\n", "sure\n", "yesterday\n")] == [False] * 5
    assert capsys.readouterr().out.startswith("Really? [y/N] ")


# --- on a real terminal ---------------------------------------------------------------------------------


@pytest.fixture
def on_terminal() -> Callable[..., str]:
    """Run Python code whose three standard streams are a terminal of 60 columns, and return what arrives there."""
    pty = pytest.importorskip("pty")
    fcntl, termios = pytest.importorskip("fcntl"), pytest.importorskip("termios")

    def run(code: str, **environment: str) -> str:
        ours, theirs = pty.openpty()
        fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 60, 0, 0))
        clean_environment = {key: value for key, value in os.environ.items() if key not in ("NO_COLOR", "COLUMNS")}
        command = [sys.executable, "-c", f"from csci.cli.console import Console\nc = Console()\n{code}"]
        child = subprocess.Popen(
            command,
            stdin=theirs,
            stdout=theirs,
            stderr=theirs,
            env={**clean_environment, "TERM": "xterm", **environment},
        )
        os.close(theirs)
        arrived = b""
        while True:
            try:
                chunk = os.read(ours, 4096)
            except OSError:  # Linux: the other side is closed
                break
            if not chunk:
                break
            arrived += chunk
        os.close(ours)
        assert child.wait(30) == 0
        return arrived.decode().replace("\r\n", "\n")

    return run


def test_colour_is_for_terminals_that_want_it(on_terminal: Callable[..., str]) -> None:
    code = "c.say('fine', 'green'); c.say('plain'); c.warn('careful')"
    assert on_terminal(code) == "\x1b[32mfine\x1b[0m\nplain\n\x1b[33mWarning: careful\x1b[0m\n"
    for environment in ({"NO_COLOR": "1"}, {"TERM": "dumb"}):
        assert on_terminal(code, **environment) == "fine\nplain\nWarning: careful\n"


def test_progress_is_one_line_that_makes_way(on_terminal: Callable[..., str]) -> None:
    code = (
        "import time\n"
        "for text in ('downloading 1 of 2', 'done', 'x' * 100):\n    time.sleep(0.11); c.progress(text)\n"
        "c.say('result')"
    )
    first, second, third, erased, last = on_terminal(code).split("\r")[1:]
    assert first == "downloading 1 of 2"
    assert second == "done".ljust(len(first)), "shorter text covers all of the longer one"
    assert third == "x" * 59, "a longer line would wrap and could not be taken back"
    assert erased == " " * 59
    assert last == "result\n"


def test_paragraphs_fit_the_terminal(on_terminal: Callable[..., str]) -> None:
    text = "word " * 30 + "https://hub.example.org/" + "x" * 70
    lines = on_terminal(f"c.explain({text!r})").splitlines()
    assert all(len(line) <= 60 for line in lines[:-1])
    assert " ".join(lines) == text, "nothing is lost, and addresses are not cut in half"


def test_cleaning() -> None:
    assert clean("Zoë 東京 ✓") == "Zoë 東京 ✓"
    assert clean("\x00\x7f\x9b") == "   "


def test_messages_for_programs(capsys: pytest.CaptureFixture[str]) -> None:
    """One line each, whatever is in them, and with what the program said besides."""
    with logging_to_stderr(logging.INFO, JsonFormatter(), also=("uvicorn",)):
        logging.getLogger("csci.http").warning("asked for %s", "/x\x1b[2J\r\nfake line \u2028", extra={"run": "a-1"})
        logging.getLogger("uvicorn.error").error("trouble")
        logging.getLogger("somebody.else").error("not ours")
        try:
            _ = 1 / 0
        except ZeroDivisionError:
            logging.getLogger("csci.hub").exception("housekeeping failed")
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 3
    assert all(line.isascii() and line.isprintable() for line in lines)
    first, second, third = map(json.loads, lines)
    assert first["message"] == "asked for /x\x1b[2J\r\nfake line \u2028"
    assert (first["level"], first["logger"], first["run"]) == ("warning", "csci.http", "a-1")
    assert set(second) == {"time", "level", "logger", "message"}
    assert "ZeroDivisionError" in third["exception"]
