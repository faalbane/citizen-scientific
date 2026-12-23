"""Which characters csci shows to people.

Titles, names and messages come from strangers and end up in other people's terminals, browsers and papers. They must not
contain anything that moves the cursor, hides, or changes the order in which the rest is read.

This is a fixed list. ``str.isprintable`` refuses every character that is newer than the Unicode tables of the running
Python, and whether a bundle is valid must not depend on that.
"""

from __future__ import annotations

import re
from typing import Final

_UNSUITABLE: Final = re.compile(
    "["
    "\x00-\x1f\x7f-\xa0\xad"  # controls, and spaces and hyphens that look like others
    "\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff0-\ufffb"  # direction, line ends, invisible characters
    "\u1680\u2000-\u200a\u202f\u205f\u3000"  # spaces of other widths
    "\ud800-\uf8ff\ufdd0-\ufdef\ufffe\uffff\U000f0000-\U0010ffff"  # not characters, or a private matter
    "\U00013430-\U0001343f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e00ff"  # layout of rare scripts, tags
    "]"
)


def is_plain(text: str) -> bool:
    """Whether ``text`` can be shown as it is, on one line."""
    return _UNSUITABLE.search(text) is None


def blanked(text: str) -> str:
    """``text`` with a space in place of every character that is not suitable."""
    return _UNSUITABLE.sub(" ", text)


def made_plain(text: str, limit: int | None = None) -> str:
    """The beginning of ``text`` on one line."""
    return blanked(text)[:limit].strip()
