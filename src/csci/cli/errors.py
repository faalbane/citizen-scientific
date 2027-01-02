"""Turning exceptions into sentences.

Whatever is not listed here is a bug, and shows its traceback.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final

from pydantic import ValidationError

from csci.blobs import BlobError
from csci.bundle import BundleError, first_problem
from csci.client import HubBusy, HubKeyChanged, HubRefused, HubUnreachable, InsecureHub
from csci.dag import GraphError
from csci.hub.backups import BackupError
from csci.hub.config import ConfigError
from csci.hub.log import LogRolledBack
from csci.hub.migrations import UpgradeError
from csci.hub.state import HubError
from csci.kernels import BuildError
from csci.loader import LoadError
from csci.python import InterpreterError
from csci.runtime.errors import HostError
from csci.worker.witness import LogTampered

# What the exit status of every command means.
FINE: Final = 0
BAD: Final = 1  # csci did what it was asked to do, and the answer is bad: a task failed, a result is wrong
TROUBLE: Final = 2  # csci could not do it, which says nothing about any result
INTERRUPTED: Final = 130


class CliError(Exception):
    """Something the user can act on. The message says what, in a sentence or two."""

    def __init__(self, message: str, status: int = TROUBLE) -> None:
        super().__init__(message)
        self.status = status


EXPLAINED: Final = (
    CliError,
    HubUnreachable,
    HubRefused,
    HubKeyChanged,
    InsecureHub,
    LogTampered,
    LoadError,
    GraphError,
    BuildError,
    InterpreterError,
    BundleError,
    BlobError,
    HostError,
    HubError,
    ConfigError,
    LogRolledBack,
    UpgradeError,
    BackupError,
    ValidationError,
    sqlite3.Error,
    OSError,
)


def explain(error: BaseException) -> str:
    """What to tell the user about one of the :data:`EXPLAINED` errors."""
    if isinstance(error, HubBusy):  # it has answered, so there is nothing wrong with the address
        return f"{error}. Try again later."
    if isinstance(error, HubUnreachable):
        return f"{error}. Check the address and your connection, or try again later."
    if isinstance(error, HubRefused):
        return f"the hub declined: {error}"
    if isinstance(error, ValidationError):
        return f"received something that this version of csci does not understand ({first_problem(error)})"
    if isinstance(error, sqlite3.Error):
        return f"the hub's database cannot be used: {error}"
    if isinstance(error, OSError) and error.strerror:
        return f"{error.filename}: {error.strerror}" if error.filename else error.strerror
    return str(error)


def gist(message: str) -> str:
    """One line of an error message that may be a whole traceback. The last one says what went wrong."""
    return (message.strip().splitlines() or [""])[-1].strip()


@contextmanager
def needs_extra(extra: str) -> Iterator[None]:
    """Wrap imports of packages that a volunteer does not need and may not have."""
    try:
        yield
    except ModuleNotFoundError as exc:
        raise CliError(
            f"this command needs the package {exc.name}, which is not installed. "
            f"Run: pip install 'citizen-scientific[{extra}]'"
        ) from exc
