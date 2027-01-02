"""Sizes, durations and names, as people write and read them.

The ``parse_...`` functions serve as argparse types, which is why they raise ArgumentTypeError.
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Final

from pydantic import TypeAdapter, ValidationError

from csci.identity import IDENTITY_RE, is_identity
from csci.model import Line, NodeId
from csci.protocol import WorkerName

_SIZE_RE: Final = re.compile(r"\A(\d{1,9}(?:\.\d+)?) ?([KMGT])(?:I?B)?\Z", re.IGNORECASE | re.ASCII)
_DURATION_RE: Final = re.compile(r"\A(\d{1,9}(?:\.\d+)?) ?([SMHD])\Z", re.IGNORECASE | re.ASCII)
_SECONDS: Final = {"s": 1, "m": 60, "h": 3600, "d": 86400}

_LINE: Final[TypeAdapter[str]] = TypeAdapter(Line)
_NODE_ID: Final[TypeAdapter[str]] = TypeAdapter(NodeId)
_WORKER_NAME: Final[TypeAdapter[str]] = TypeAdapter(WorkerName)


def parse_size(text: str) -> int:
    """``512M`` or ``4GiB`` in bytes. Units are powers of 1024 however they are spelled, as for the limits of a task."""
    match = _SIZE_RE.match(text.strip())
    if match is None or float(match[1]) == 0:
        raise argparse.ArgumentTypeError(f"{text!r} is not a size; write 512M or 4GiB, for example")
    return int(float(match[1]) * 1024 ** (1 + "kmgt".index(match[2].lower())))


def parse_duration(text: str) -> float:
    """``30m`` or ``6h`` in seconds."""
    match = _DURATION_RE.match(text.strip())
    if match is None or float(match[1]) == 0:
        raise argparse.ArgumentTypeError(f"{text!r} is not a duration; write 30m or 6h, for example")
    return float(match[1]) * _SECONDS[match[2].lower()]


def parse_count(text: str) -> int:
    """A whole number of at least 1."""
    if not text.isascii() or not text.isdigit() or int(text) == 0:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number of at least 1")
    return int(text)


def parse_port(text: str) -> int:
    if not text.isascii() or not text.isdigit() or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError(f"{text!r} is not a port number between 1 and 65535")
    return int(text)


def parse_listener(text: str) -> tuple[str, int]:
    """``127.0.0.1:9464`` or ``[::1]:9464``. A port alone means this computer only."""
    host, _, port = text.rpartition(":")
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if (":" in bare) != (bare != host) or (not host and ":" in text):
        raise argparse.ArgumentTypeError(f"{text!r} is not an address with a port, such as 127.0.0.1:9464")
    return bare or "127.0.0.1", parse_port(port)


def parse_line(text: str) -> str:
    """A title or a reason that others will read."""
    try:
        return _LINE.validate_python(text)
    except ValidationError:
        raise argparse.ArgumentTypeError("must be one line of 1 to 200 printable characters") from None


def parse_volunteer_name(text: str) -> str:
    try:
        return _WORKER_NAME.validate_python(text)
    except ValidationError:
        raise argparse.ArgumentTypeError("a name is one line of 1 to 40 printable characters") from None


def parse_key(text: str) -> str:
    """The public id of a volunteer, a scientist or a hub."""
    if not is_identity(text):
        if IDENTITY_RE.match(text) is not None:
            raise argparse.ArgumentTypeError(
                f"{text!r} is a key for which anybody can make signatures, so it proves nothing"
            )
        raise argparse.ArgumentTypeError(
            f"{text[:80]!r} is not a key: keys are ed25519: followed by 64 hexadecimal digits, all in lower case"
        )
    return text


def parse_replay(text: str) -> str | int:
    """How many tasks ``csci verify`` re-executes."""
    if text == "all":
        return text
    if text.isascii() and text.isdigit():
        return int(text)
    raise argparse.ArgumentTypeError(f"{text!r} is neither 'all' nor a number of tasks")


def parse_id(text: str) -> str:
    """The id of a run or a task."""
    try:
        return _NODE_ID.validate_python(text)
    except ValidationError:
        raise argparse.ArgumentTypeError(f"{text!r} cannot be the id of a run or a task") from None


def format_size(size: int) -> str:
    if size < 1024:
        return plural(size, "byte")
    value, unit = size / 1024, "KiB"
    for larger in ("MiB", "GiB", "TiB"):
        if value < 1024:
            break
        value, unit = value / 1024, larger
    return f"{value:.1f} {unit}"


def format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes = round(seconds / 60)
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if minutes else f"{hours} h"


def format_fuel(fuel: int) -> str:
    """Executed instructions in the notation of ``Limits(fuel=10**10)``."""
    return f"{fuel:.1e}".replace("e+0", "e").replace("e+", "e")


def format_time(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, UTC).astimezone().strftime("%Y-%m-%d %H:%M")


def plural(count: int, noun: str, nouns: str = "") -> str:
    return f"{count:,} {noun if count == 1 else nouns or f'{noun}s'}"


def some_of(names: Sequence[str], most: int = 3) -> str:
    """``a, b, c and 4 more``."""
    if len(names) <= most:
        return ", ".join(names)
    return f"{', '.join(names[:most])} and {len(names) - most:,} more"
