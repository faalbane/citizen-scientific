"""Load a graph from a Python file, with parameters from the command line.

A graph file defines either a module-level :class:`~csci.Graph` named ``graph``, or a function ``graph(...)`` that
returns one. Parameters of the function become ``-p name=value`` options, converted to the type of their default::

    def graph(limit: int = 10**8, segments: int = 32) -> Graph: ...

    $ csci run primes/graph.py -p limit=1000000000

Loading a graph file runs it. That is fine for your own files, which is the only thing this is for: volunteers never
load graph files, they receive WebAssembly.
"""

from __future__ import annotations

import inspect
import runpy
import sys
import types
import typing
from collections.abc import Callable, Mapping
from decimal import Decimal, InvalidOperation
from pathlib import Path

from csci.sdk import Graph


class LoadError(Exception):
    """The file does not define a usable graph."""


def _kind(parameter: inspect.Parameter) -> object:
    """What a parameter takes: the type of its default or, if there is none or it is None, what its annotation says."""
    if parameter.default not in (None, inspect.Parameter.empty):
        return type(parameter.default)
    annotation = parameter.annotation
    if typing.get_origin(annotation) in (typing.Union, types.UnionType):
        choices = [choice for choice in typing.get_args(annotation) if choice is not types.NoneType]
        annotation = choices[0] if len(choices) == 1 else annotation
    return str if annotation is inspect.Parameter.empty else annotation


def _convert(name: str, text: str, parameter: inspect.Parameter) -> object:
    kind = _kind(parameter)
    if kind is str:
        return text
    if kind is bool:
        if text.lower() in {"1", "true", "yes"}:
            return True
        if text.lower() in {"0", "false", "no"}:
            return False
        raise LoadError(f"parameter {name!r} must be true or false, not {text!r}")
    if kind is int:
        try:
            number = Decimal(text)  # exact, and understands 1e9 and 1_000
        except InvalidOperation:
            number = Decimal("NaN")
        if number.is_finite() and number == number.to_integral_value():
            return int(number)
        raise LoadError(f"parameter {name!r} must be a whole number, not {text!r}")
    if kind is float:
        try:
            return float(text)
        except ValueError:
            raise LoadError(f"parameter {name!r} must be a number, not {text!r}") from None
    raise LoadError(
        f"parameter `{parameter}` cannot be given with -p. That is only possible for text, numbers and true or false"
    )


def parse_params(pairs: list[str]) -> dict[str, str]:
    """Turn ``["a=1", "b=x"]`` into a dictionary."""
    params = {}
    for pair in pairs:
        name, separator, value = pair.partition("=")
        if not separator or not name:
            raise LoadError(f"expected name=value, got {pair!r}")
        params[name] = value
    return params


def example_path(name: str) -> Path:
    """The graph file of an example that comes with csci, such as ``primes``."""
    here = Path(__file__).resolve().parent
    # The package contains a copy of the examples. In a checkout, they are at the root of the repository instead.
    for examples in (here / "_examples", here.parents[1] / "examples"):
        graph = examples / name / "graph.py"
        if graph.is_file():
            return graph
    raise LoadError(f"there is no example called {name!r}")


def _parameters(function: Callable[..., object]) -> Mapping[str, inspect.Parameter]:
    try:
        return inspect.signature(function, eval_str=True).parameters
    except Exception:  # an annotation is text that only a type checker understands
        return inspect.signature(function).parameters


def load_graph(path: Path, params: Mapping[str, str] | None = None) -> Graph:
    """Run the graph file at ``path`` and return its graph."""
    given = dict(params or {})
    if not path.is_file():
        raise LoadError(f"{path} does not exist")
    # Let a graph file import helpers that live next to it, as if it had been run directly.
    directory = str(path.resolve().parent)
    sys.path.insert(0, directory)
    try:
        found = runpy.run_path(str(path), run_name="csci_graph").get("graph")
        if callable(found) and not isinstance(found, Graph):
            parameters = _parameters(found)
            unknown = sorted(set(given) - set(parameters))
            if unknown:
                known = ", ".join(parameters) or "none"
                raise LoadError(f"{path} has no parameter {unknown[0]!r}; it has: {known}")
            values = {name: _convert(name, text, parameters[name]) for name, text in given.items()}
            try:
                found = found(**values)
            except ValueError as exc:  # includes failed validation of limits, names and paths
                raise LoadError(f"{path}: {exc}") from exc
        elif given:
            raise LoadError(f"{path} defines a fixed graph and takes no parameters")
    finally:
        sys.path.remove(directory)
    if not isinstance(found, Graph):
        raise LoadError(f"{path} must define a Graph named 'graph', or a function 'graph' that returns one")
    return found
