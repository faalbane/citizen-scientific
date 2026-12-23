"""The files that tasks produced: shown if they are short, saved if somebody says where."""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import TypeAdapter, ValidationError

from csci.blobs import BlobStore
from csci.canonical import digest_bytes
from csci.cli.console import Console
from csci.cli.errors import CliError
from csci.cli.values import format_size, plural, some_of
from csci.model import NodeId, OutputName
from csci.text import is_plain

MAX_SHOWN_BYTES: Final = 4096
MAX_SHOWN_FILES: Final = 20
STREAMS: Final = ("stdout", "stderr")
_LAYOUT: Final = str.maketrans("", "", "\n\r\t")

_NODE_ID: Final[TypeAdapter[str]] = TypeAdapter(NodeId)
_OUTPUT_NAME: Final[TypeAdapter[str]] = TypeAdapter(OutputName)


@dataclass(frozen=True)
class OutputFile:
    """One file of one task. ``name`` is ``stdout``, ``stderr`` or starts with ``out/``."""

    task: str
    name: str
    digest: str
    size: int

    @property
    def label(self) -> str:
        return f"{self.task}/{self.name}"

    @property
    def is_noise(self) -> bool:
        """Every task has a stdout and a stderr, and most are empty."""
        return self.size == 0 and self.name in STREAMS


def left_over(directory: Path, files: Collection[OutputFile]) -> str | None:
    """A warning if ``directory`` holds results that are not among ``files``, which have just been written there.

    Results of two computations next to each other look like the results of one.
    """
    ours = {directory / _safe_path(file) for file in files}
    tasks = {file.task for file in files}
    others: list[str] = []
    for task in sorted(path for path in directory.iterdir() if path.is_dir()):
        found = [task / name for name in STREAMS] + sorted((task / "out").rglob("*"))
        strangers = [path for path in found if path.is_file() and path not in ours]
        if task.name in tasks:
            others += [path.relative_to(directory).as_posix() for path in strangers]
        elif strangers:
            others.append(task.name)
    if not others:
        return None
    return f"{directory} still holds results of an earlier computation: {some_of(others)}."


def save(store: BlobStore, files: Iterable[OutputFile], directory: Path) -> list[Path]:
    """Write files to ``directory/task/name`` and return where they went."""
    written = []
    for file in files:
        target = directory / _safe_path(file)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(store.get(file.digest))
        written.append((file, target))
    # On Windows and macOS, a.txt and A.txt are the same file. On Windows, so are "a" and "a.", and "nul" is none at all.
    for file, target in written:
        if digest_bytes(target.read_bytes()) != file.digest:
            raise CliError(
                f"this computer cannot store {file.label} under that name: {target} now holds something else, probably another "
                "output whose name is nearly the same. Do this on another system, such as Linux."
            )
    return [target for _, target in written]


def _safe_path(file: OutputFile) -> Path:
    """Where a file goes. Names can come from a hub, which must not get to write anywhere else."""
    try:
        return Path(_NODE_ID.validate_python(file.task), _OUTPUT_NAME.validate_python(file.name))
    except ValidationError as exc:
        raise CliError(f"the hub names an output that cannot exist: {file.label[:200]!r}") from exc


def show(console: Console, store: BlobStore, files: Iterable[OutputFile]) -> None:
    """Print what is short and readable, and mention the rest."""
    listed = list(files)
    for file in listed[:MAX_SHOWN_FILES]:
        text = as_text(store.get(file.digest)) if file.size <= MAX_SHOWN_BYTES else None
        size = format_size(file.size)
        console.say(f"{file.label}  ({size if text is not None else f'{size}, use -o DIR to save it'})", "bold")
        if text is not None:
            console.block(text)
    if len(listed) > MAX_SHOWN_FILES:
        console.say(f"... and {plural(len(listed) - MAX_SHOWN_FILES, 'more file')}; use -o DIR to save them all.")


def as_text(data: bytes) -> str | None:
    """The text in ``data``, or None if it is something else."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if is_plain(text.translate(_LAYOUT)) else None
