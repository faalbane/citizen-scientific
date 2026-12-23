from __future__ import annotations

from pathlib import Path

import pytest

from csci.loader import LoadError, load_graph, parse_params

FILE = """
from csci import Graph
import helper

def graph(count: int = 3, scale: float = 1.5, label: str = "x", fast: bool = False):
    g = Graph(f"demo-{count}-{scale}-{label}-{fast}-{helper.VALUE}")
    k = g.kernel("k", b"k")
    for n in range(count):
        g.task(f"t{n}", k, args=[n])
    return g
"""


@pytest.fixture
def path(tmp_path: Path) -> Path:
    (tmp_path / "helper.py").write_text("VALUE = 7")
    target = tmp_path / "graph.py"
    target.write_text(FILE)
    return target


def test_parameters_are_converted(path: Path) -> None:
    assert load_graph(path).name == "demo-3-1.5-x-False-7"
    params = parse_params(["count=1e1", "scale=2", "label=a=b", "fast=yes"])
    assert load_graph(path, params).name == "demo-10-2.0-a=b-True-7"
    assert load_graph(path, {"count": "1_0"}).name.startswith("demo-10-")
    assert parse_whole(path, "1e16") == 10**16


def parse_whole(path: Path, text: str) -> int:
    path.write_text("from csci import Graph\ndef graph(n: int = 1): return Graph(f'n-{n}')")
    return int(load_graph(path, {"n": text}).name[2:])


def test_errors_inside_the_graph_function_are_load_errors(path: Path) -> None:
    path.write_text("def graph(n: int = 1): raise ValueError('n must be odd')")
    with pytest.raises(LoadError, match="n must be odd"):
        load_graph(path, {"n": "2"})


@pytest.mark.parametrize(
    ("params", "message"),
    [
        ({"nope": "1"}, "no parameter 'nope'; it has: count, scale, label, fast"),
        ({"count": "1.5"}, "whole number"),
        ({"count": "many"}, "whole number"),
        ({"scale": "x"}, "must be a number"),
        ({"fast": "maybe"}, "true or false"),
    ],
)
def test_bad_parameters_are_explained(path: Path, params: dict[str, str], message: str) -> None:
    with pytest.raises(LoadError, match=message):
        load_graph(path, params)


def test_parameters_that_cannot_be_given_as_text(path: Path) -> None:
    """``sizes=1,2`` once arrived as text, and ``for size in sizes`` went through its characters."""
    path.write_text(
        "from csci import Graph\n"
        "def graph(must, sizes=(1, 2), label=None):\n"
        "    return Graph(f'g-{must}-{len(sizes)}-{label}')\n"
    )
    assert load_graph(path, {"must": "a", "label": "b"}).name == "g-a-2-b"
    with pytest.raises(LoadError, match=r"parameter `sizes=\(1, 2\)` cannot be given with -p"):
        load_graph(path, {"must": "a", "sizes": "1,2,3"})


@pytest.mark.parametrize("future", ["", "from __future__ import annotations\n"])
def test_without_a_default_the_annotation_counts(path: Path, future: str) -> None:
    """`-p n=1e6` arrived as text. The kernel read a 1, and the result was wrong without a word."""
    source = "from csci import Graph\ndef graph(n: int, m: float | None = None, s: list[int] | None = None):\n"
    path.write_text(future + source + "    return Graph(f'g-{n * 2}-{m}')\n")
    assert load_graph(path, {"n": "1e3", "m": "2"}).name == "g-2000-2.0"
    with pytest.raises(LoadError, match="'n' must be a whole number"):
        load_graph(path, {"n": "many"})
    with pytest.raises(LoadError, match="cannot be given with -p"):
        load_graph(path, {"n": "1", "s": "300,400"})


def test_bad_files(tmp_path: Path) -> None:
    with pytest.raises(LoadError, match="does not exist"):
        load_graph(tmp_path / "missing.py")
    (tmp_path / "empty.py").write_text("")
    with pytest.raises(LoadError, match="must define a Graph"):
        load_graph(tmp_path / "empty.py")
    (tmp_path / "fixed.py").write_text("from csci import Graph\ngraph = Graph('fixed')")
    assert load_graph(tmp_path / "fixed.py").name == "fixed"
    with pytest.raises(LoadError, match="takes no parameters"):
        load_graph(tmp_path / "fixed.py", {"a": "1"})
    with pytest.raises(LoadError, match="name=value"):
        parse_params(["oops"])
