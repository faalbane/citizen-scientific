from __future__ import annotations

import sys
import unicodedata

import pytest

from csci.text import blanked, is_plain, made_plain

# Signs of Arabic and Kaithi numbers and verses. Unicode counts them as formatting, but they are there to be seen.
VISIBLE = {*range(0x600, 0x606), 0x6DD, 0x70F, 0x890, 0x891, 0x8E2, 0x110BD, 0x110CD}


def test_what_the_running_python_knows_agrees() -> None:
    """Every character that is assigned is either shown or refused for a reason."""
    for code in range(sys.maxunicode + 1):
        char = chr(code)
        category = unicodedata.category(char)
        if category == "Cn" or code in VISIBLE:
            continue
        shown = category[0] in "LMNPS" or char == " "
        assert is_plain(char) == shown, f"U+{code:04X} {category}"


@pytest.mark.parametrize("char", ["\U0001fae8", "\U0001fae9", "\U0002ebf0", "\U0001cc00", "\u0378"])
def test_characters_newer_than_this_python_are_fine(char: str) -> None:
    """The same bundle was valid with Python 3.13 and invalid with 3.11, because of an emoji in its title."""
    assert is_plain(f"Earthquake statistics {char}")


@pytest.mark.parametrize(
    "trick", ["\x1b[2J", "a\nb", "\u202egnp.txt", "\u2066x", "zero\u200bwidth", "\ud800", "\U000e0041"]
)
def test_tricks(trick: str) -> None:
    assert not is_plain(trick)
    assert is_plain(blanked(trick))
    assert len(blanked(trick)) == len(trick)


def test_the_beginning_of_a_text() -> None:
    assert made_plain(" a\tb\n") == "a b"
    assert made_plain("abcdef", 3) == "abc"
    assert made_plain("ab cdef", 3) == "ab"
