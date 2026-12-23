"""Write what the dashboard of a hub shows at the moment as static files, for a web server without a hub behind it.

    uv run csci demo --keep
    uv run python tools/record_dashboard.py http://127.0.0.1:PORT site

The page at https://faalbane.github.io/citizen-scientific/ is made this way.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import httpx

HOME = "https://github.com/faalbane/citizen-scientific"
STATIC = Path(__file__).parents[1] / "src" / "csci" / "hub" / "static"
RECORDED = 'const recorded = (path) => `.${path}${path.startsWith("/v1/blobs/") ? "" : ".json"}`;\n'

# What has to be different in the page. Every text must be there as often as it says, or the page has changed.
SCRIPT = (
    ("async function get(path, how", RECORDED + "\nasync function get(path, how", 1),
    ("await fetch(path, {", "await fetch(recorded(path), {", 1),
    ("href: `/v1/log/entries/${index}`", "href: recorded(`/v1/log/entries/${index}`)", 1),
    ("href: `/v1/blobs/${digest}`", "href: recorded(`/v1/blobs/${digest}`)", 1),
    ("location.origin", '"https://hub.example.org"', 3),
)
PAGE = (
    ('"/static/', '"static/', 4),
    ('href="/v1/stats"', 'href="v1/stats.json"', 2),
    ('href="/v1/runs"', 'href="v1/runs.json"', 2),
    ('href="/v1/log/checkpoint"', 'href="v1/log/checkpoint.json"', 1),
)


def changed(text: str, changes: tuple[tuple[str, str, int], ...]) -> str:
    for old, new, count in changes:
        if text.count(old) != count:
            raise SystemExit(
                f"{old!r} is in the page {text.count(old)} times and not {count}. Adapt {Path(__file__).name}"
            )
        text = text.replace(old, new)
    return text


def digests(value: Any) -> set[str]:
    """Every digest in a JSON document, at any depth."""
    if isinstance(value, dict):
        return set().union(*map(digests, value.values()))
    if isinstance(value, list):
        return set().union(*map(digests, value))
    return {value} if isinstance(value, str) and value.startswith("sha256:") else set()


def record(hub: str, site: Path) -> None:
    files: set[str] = set()

    def ask(path: str, *, is_json: bool = True) -> Any:
        data = httpx.get(hub + path, timeout=30).raise_for_status().content
        target = site / f"{path.lstrip('/')}{'' if path.startswith('/v1/blobs/') else '.json'}"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return json.loads(data) if is_json else None

    for path in ("/healthz", "/v1/hub", "/v1/workers", "/v1/log/recent"):
        ask(path)
    ask("/v1/log/checkpoint", is_json=False)
    size = ask("/v1/stats")["log_size"]
    ask(f"/v1/log/retracted/{size}")
    for index in range(size):
        ask(f"/v1/log/entries/{index}")
    for run in ask("/v1/runs")["runs"]:
        about, offset = ask(f"/v1/runs/{run['id']}"), 0
        files |= {about["manifest"], *(kernel["digest"] for kernel in about["kernels"].values())}
        ask(f"/v1/runs/{run['id']}/contributors")
        while offset is not None:
            page = ask(f"/v1/runs/{run['id']}/nodes/{offset}")
            for node in page["nodes"]:
                if node["receipt"] is not None:
                    entry = json.loads((site / f"v1/log/entries/{node['receipt']}.json").read_bytes())
                    files |= {*entry["outcome"]["outputs"].values(), *entry["unit"]["files"].values()}
            offset = page["next"]
    for digest in sorted(files):
        ask(f"/v1/blobs/{digest}", is_json=False)

    static = site / "static"
    static.mkdir(exist_ok=True)
    for name in ("style.css", "favicon.svg"):
        (static / name).write_bytes((STATIC / name).read_bytes())
    (static / "app.js").write_text(changed((STATIC / "app.js").read_text(encoding="utf-8"), SCRIPT), encoding="utf-8")
    notice = (
        f'<p class="notice">This is a recording of a real hub, made on {time.strftime("%d %B %Y", time.gmtime()).lstrip("0")}. '
        f'Nothing is running behind this page. <a href="{HOME}#readme">How to run a hub, or volunteer for one</a>.</p>'
    )
    place = '<main id="content" tabindex="-1">'
    page = changed((STATIC / "index.html").read_text(encoding="utf-8"), (*PAGE, (place, f"{place}\n    {notice}", 1)))
    (site / "index.html").write_text(page, encoding="utf-8")
    (site / ".nojekyll").touch()


if __name__ == "__main__":
    record(sys.argv[1].rstrip("/"), Path(sys.argv[2]))
