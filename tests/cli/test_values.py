from __future__ import annotations

from argparse import ArgumentTypeError
from collections.abc import Callable

import pytest

from csci.cli import values


@pytest.mark.parametrize(
    ("text", "size"),
    [
        ("512M", 512 * 2**20),
        ("4GiB", 4 * 2**30),
        ("1.5g", 3 * 2**29),
        ("64 kb", 2**16),
        ("2TB", 2**41),
        (" 1M ", 2**20),
    ],
)
def test_sizes(text: str, size: int) -> None:
    assert values.parse_size(text) == size


@pytest.mark.parametrize(
    ("text", "seconds"), [("90s", 90), ("30m", 1800), ("6h", 21600), ("1.5H", 5400), ("2d", 172800), ("5 m", 300)]
)
def test_durations(text: str, seconds: float) -> None:
    assert values.parse_duration(text) == seconds


@pytest.mark.parametrize(
    ("parse", "text"),
    [
        *[(values.parse_size, text) for text in ("", "4", "4096", "-1G", "0G", "4X", "G", "1e3M", "4G extra", "٤G")],
        *[(values.parse_duration, text) for text in ("", "30", "-1h", "0m", "1h30", "h", "1y", "nan h")],
        *[(values.parse_count, text) for text in ("", "0", "-1", "1.5", "two", "²")],
        *[(values.parse_port, text) for text in ("", "0", "65536", "http")],
        *[(values.parse_listener, text) for text in ("", ":", ":80", "::1:80", "[::1]", "host", "[host]:80", "a:b:80")],
        *[(values.parse_replay, text) for text in ("", "some", "-1", "1.5")],
        *[(values.parse_volunteer_name, text) for text in ("", "x" * 41, "two\nlines", "\x1b[31mred")],
        *[(values.parse_line, text) for text in ("", "x" * 201, "bell\a")],
        *[(values.parse_id, text) for text in ("", "../x", "a/b", "-a", "a b")],
        *[(values.parse_key, text) for text in ("", "ed25519:12", "ed25519:" + "0" * 64)],
    ],
)
def test_nonsense_is_refused(parse: Callable[[str], object], text: str) -> None:
    """A bare number is refused as well: nobody who writes --memory 4 means four bytes."""
    with pytest.raises(ArgumentTypeError):
        parse(text)


def test_values_that_need_no_conversion() -> None:
    assert values.parse_replay("all") == "all"
    assert values.parse_replay("0") == 0
    assert values.parse_volunteer_name("Zoë") == "Zoë"
    assert values.parse_id("primes-1") == "primes-1"


def test_formats() -> None:
    assert [values.format_size(size) for size in (0, 1, 1023, 1024, 1536, 2**30, 5 * 2**50)] == [
        "0 bytes",
        "1 byte",
        "1,023 bytes",
        "1.0 KiB",
        "1.5 KiB",
        "1.0 GiB",
        "5120.0 TiB",
    ]
    assert [values.format_duration(seconds) for seconds in (0.04, 59.94, 90, 3599, 3600, 9000)] == [
        "0.0 s",
        "59.9 s",
        "2 min",
        "1 h",
        "1 h",
        "2 h 30 min",
    ]
    assert [values.format_fuel(fuel) for fuel in (5, 13_775_593, 10**10, 10**15)] == [
        "5.0e0",
        "1.4e7",
        "1.0e10",
        "1.0e15",
    ]
    assert values.plural(1, "task") == "1 task"
    assert values.plural(2000, "task") == "2,000 tasks"
    assert values.some_of(["a", "b"]) == "a, b"
    assert values.some_of(list("abcde")) == "a, b, c and 2 more"


def test_every_size_that_is_shown_can_be_typed() -> None:
    for size in (2**20, 512 * 2**20, 3 * 2**29):
        assert values.parse_size(values.format_size(size)) == size


@pytest.mark.parametrize(
    ("text", "meant"),
    [
        ("9464", ("127.0.0.1", 9464)),
        ("0.0.0.0:1", ("0.0.0.0", 1)),  # noqa: S104 - what an operator might type
        ("[::1]:9464", ("::1", 9464)),
        ("localhost:9464", ("localhost", 9464)),
    ],
)
def test_where_to_listen(text: str, meant: tuple[str, int]) -> None:
    assert values.parse_listener(text) == meant
