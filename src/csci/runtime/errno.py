"""WASI preview1 errno values used by the runtime."""

from __future__ import annotations

from typing import Final

SUCCESS: Final = 0
BADF: Final = 8
EXIST: Final = 20
FAULT: Final = 21
ILSEQ: Final = 25
INVAL: Final = 28
ISDIR: Final = 31
MFILE: Final = 33
NAMETOOLONG: Final = 37
NOENT: Final = 44
NOMEM: Final = 48
NOSPC: Final = 51
NOTDIR: Final = 54
NOTEMPTY: Final = 55
NOTSOCK: Final = 57
NOTSUP: Final = 58
ROFS: Final = 69
SPIPE: Final = 70
NOTCAPABLE: Final = 76


class WasiError(Exception):
    """Raised inside a host function to return ``code`` to the guest."""

    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code
