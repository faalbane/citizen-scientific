"""Stopping in an orderly way when somebody asks for it."""

from __future__ import annotations

import signal
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Final

INTERRUPT: Final = signal.SIGINT
# Windows knows no SIGHUP, which elsewhere means that the terminal was closed.
TERMINATE: Final = tuple(getattr(signal, name) for name in ("SIGTERM", "SIGHUP") if hasattr(signal, name))
SUSPEND: Final = tuple(getattr(signal, name) for name in ("SIGTSTP",) if hasattr(signal, name))  # Ctrl-Z


@contextmanager
def handling(signals: tuple[signal.Signals, ...], handler: Callable[[int], None]) -> Iterator[None]:
    """Call ``handler`` with the number of any of ``signals`` that arrives while the block runs.

    Signals that are being ignored stay ignored. That is how ``nohup`` and background jobs ask to be left alone.
    """
    if threading.current_thread() is not threading.main_thread():
        yield  # only the main thread can receive signals
        return
    wanted = [number for number in signals if signal.getsignal(number) is not signal.SIG_IGN]
    previous = {number: signal.signal(number, lambda received, _: handler(received)) for number in wanted}
    try:
        yield
    finally:
        for number, old in previous.items():
            signal.signal(number, old if old is not None else signal.SIG_DFL)


def raise_interrupt(_: int) -> None:
    """Make a request to terminate look like Ctrl-C, so that sandboxes are stopped and temporary files removed."""
    raise KeyboardInterrupt
