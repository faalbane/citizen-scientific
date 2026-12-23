"""The programs in ``tools/``. The recorder of the dashboard depends on the text of the page, so it breaks unnoticed."""

from __future__ import annotations

import json
import re
import runpy
from pathlib import Path
from typing import Any

from tests.cli.conftest import RealHub

TOOLS = Path(__file__).parents[2] / "tools"


def tool(name: str) -> dict[str, Any]:
    return runpy.run_path(str(TOOLS / f"{name}.py"))


def test_a_recording_of_the_dashboard(finished: RealHub, tmp_path: Path) -> None:
    tool("record_dashboard")["record"](finished.url, tmp_path)
    page = (tmp_path / "index.html").read_text(encoding="utf-8")
    assert "This is a recording of a real hub" in page
    links = re.findall(r'(?:href|src)="([^"#:]+)"', page)
    assert len(links) > 5
    assert [link for link in links if not (tmp_path / link).is_file()] == []
    size = json.loads((tmp_path / "v1" / "stats.json").read_bytes())["log_size"]
    assert len(list((tmp_path / "v1" / "log" / "entries").iterdir())) == size > 0
    assert (tmp_path / "v1" / "runs" / finished.run / "nodes" / "0.json").is_file()
    assert finished.url not in (tmp_path / "static" / "app.js").read_text(encoding="utf-8")


def test_the_simulated_ring() -> None:
    assert tool("simulate_ring")["one_world"](1, 60, 2, 6) in {True, False}
