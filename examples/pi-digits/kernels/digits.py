"""Hexadecimal digits of pi from any position on, without computing the ones before it.

usage: digits.py POSITION COUNT

Writes POSITION and the COUNT digits from there on to /out/digits.txt. Position p is the digit worth 16**-p: pi is
3.243F... in hexadecimal, with a 3 at position 0 and a 2 at position 1.

Bailey, Borwein and Plouffe found that pi is the sum, over k = 0, 1, 2, ..., of

    16**-k * (4/(8k + 1) - 2/(8k + 4) - 1/(8k + 5) - 1/(8k + 6))

Multiplied by 16**(POSITION - 1), that has the wanted digits right behind the point. What is in front of the point does
not matter, so whole numbers can be dropped from every term before adding it up. Modular exponentiation finds what is
left of a term without ever writing out the huge power of 16.
"""

import sys
from pathlib import Path


def term(k: int) -> tuple[int, int]:
    """The bracket in the formula above as one fraction: numerator, denominator."""
    return (120 * k + 151) * k + 47, (((512 * k + 1024) * k + 712) * k + 194) * k + 15


def scaled_sum(position: int, places: int) -> tuple[int, int]:
    """The part of 16**(position - 1) * pi behind the point, in units of 16**-places.

    Returns ``low, error``. The exact value, give or take a whole number, lies between ``low`` and ``low + error``.
    """
    unit = 16**places
    low = 0
    for k in range(position):  # the power of 16 is a whole number: keep the remainder of the division
        numerator, denominator = term(k)
        remainder = pow(16, position - 1 - k, denominator) * numerator % denominator
        low += remainder * unit // denominator
    for k in range(position, position + places):  # the power of 16 is a fraction: these terms fade away
        numerator, denominator = term(k)
        low += numerator * 16 ** (position - 1 - k + places) // denominator
    # Each division above rounded down by less than one unit, and all terms left out are worth less than one together.
    return low, position + places + 1


def hex_digits(position: int, count: int, guard: int = 16) -> str:
    """The ``count`` digits from ``position`` on. ``guard`` more are computed at first, to absorb rounding errors."""
    while True:
        low, error = scaled_sum(position, count + guard)
        digits = low >> 4 * guard
        if digits == (low + error) >> 4 * guard:  # whatever the exact value is, it has these digits
            return f"{digits % 16**count:0{count}X}"
        guard *= 2


def main() -> None:
    try:
        position, count = map(int, sys.argv[1:])
    except ValueError:
        sys.exit("usage: digits.py POSITION COUNT")
    if position < 0 or count < 1:
        sys.exit("POSITION must be at least 0 and COUNT at least 1")
    Path("/out/digits.txt").write_text(f"{position} {hex_digits(position, count)}\n")


if __name__ == "__main__":
    main()
