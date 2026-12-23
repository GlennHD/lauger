"""Measures how much of the Rust code the tests run, and publishes it in this repository.

    coverage.py measure <lcov file>... print a summary as JSON
    coverage.py publish <folder>       update the coverage branch, checked out there

Nothing goes to another service. The summary comes from standard input when publishing.
"""

import csv
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

# Only for tests, or writes test data
NOT_COUNTED = re.compile(r"src/(bin/.*|demo|fake|scale|sim|.*/tests)\.rs$")
COLORS = {
    "light": {"text": "#182126", "dim": "#586670", "line": "#d3dade", "accent": "#0b6470"},
    "dark": {"text": "#e2e8eb", "dim": "#93a1aa", "line": "#303a42", "accent": "#56bccb"},
}


def tests_start(path):
    """The line where the tests inside a source file begin"""
    lines = Path(path).read_text().splitlines()
    for number, (line, following) in enumerate(zip(lines, lines[1:]), 1):
        if line == "#[cfg(test)]" and re.match(r"(pub )?mod \w+ \{", following):
            return number
    return len(lines) + 1


def measure(reports):
    """A line counts as covered if any of the reports has it."""
    files = {}
    for report in reports:
        lines, end = None, 0
        for line in Path(report).read_text().splitlines():
            kind, _, value = line.partition(":")
            if kind == "SF":
                name = os.path.relpath(value)
                lines = None if NOT_COUNTED.search(name) else files.setdefault(name, {})
                end = 0 if lines is None else tests_start(name)
            elif kind == "DA" and lines is not None:
                number, count = map(int, value.split(",")[:2])
                if number < end:
                    lines[number] = lines.get(number, False) or count > 0
    files = {name: [sum(lines.values()), len(lines)] for name, lines in sorted(files.items()) if lines}
    if not files:
        raise SystemExit("no coverage was measured")
    return {"covered": sum(n[0] for n in files.values()), "lines": sum(n[1] for n in files.values()), "files": files}


def badge(percent):
    color = "#1f7a3d" if percent >= 80 else "#8a5300" if percent >= 60 else "#b3261e"
    text = f"{percent:.1f}%"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="114" height="20" role="img" aria-label="coverage: {text}">
<clipPath id="r"><rect width="114" height="20" rx="3"/></clipPath>
<g clip-path="url(#r)"><rect width="64" height="20" fill="#444d56"/><rect x="64" width="50" height="20" fill="{color}"/></g>
<g fill="#fff" text-anchor="middle" font-family="-apple-system,'Segoe UI',Helvetica,Arial,sans-serif" font-size="11"><text x="32" y="14">coverage</text><text x="89" y="14">{text}</text></g>
</svg>
"""


def trend(rows, theme):
    """The last measurements as a line"""
    color, rows = COLORS[theme], rows[-60:]
    values = [float(row[2]) for row in rows]
    low = max(0, min(values) // 5 * 5 - 5)
    high = min(100, max(values) // 5 * 5 + 5)
    x = lambda n: 50 + n * 690 / max(1, len(values) - 1)
    y = lambda value: 150 - (value - low) * 125 / (high - low)
    grid = "".join(
        f'<path d="M50 {y(value):.1f}H740" stroke="{color["line"]}"/>'
        f'<text x="42" y="{y(value) + 4:.1f}" text-anchor="end" fill="{color["dim"]}">{value:.0f}%</text>'
        for value in (low, (low + high) / 2, high)
    )
    points = " ".join(f"{x(n):.1f},{y(value):.1f}" for n, value in enumerate(values))
    last = f'<circle class="last" cx="{x(len(values) - 1):.1f}" cy="{y(values[-1]):.1f}" r="4" fill="{color["accent"]}"/>'
    dates = (
        f'<text x="50" y="174" fill="{color["dim"]}">{rows[0][0]}</text>'
        f'<text x="740" y="174" text-anchor="end" fill="{color["dim"]}">{rows[-1][0]}</text>'
    )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 184" width="760" role="img" aria-label="Coverage over time, now {values[-1]:.1f}%">
<style>
.line {{ stroke-dasharray: 1; animation: draw 8s infinite; }}
.last {{ animation: show 8s infinite; }}
@keyframes draw {{ 0% {{ stroke-dashoffset: 1; opacity: 1; }} 30%, 95% {{ stroke-dashoffset: 0; opacity: 1; }} 100% {{ stroke-dashoffset: 0; opacity: 0; }} }}
@keyframes show {{ 0%, 28% {{ opacity: 0; }} 32%, 95% {{ opacity: 1; }} 100% {{ opacity: 0; }} }}
@media (prefers-reduced-motion: reduce) {{ .line, .last {{ animation: none; }} }}
</style>
<g font-family="-apple-system,'Segoe UI',Helvetica,Arial,sans-serif" font-size="12">{grid}{dates}
<polyline class="line" pathLength="1" points="{points}" fill="none" stroke="{color["accent"]}" stroke-width="2.5" stroke-linejoin="round"/>{last}</g>
</svg>
"""


def publish(folder, summary):
    percent = 100 * summary["covered"] / summary["lines"]
    commit = os.environ.get("GITHUB_SHA", "")[:7]
    history = folder / "history.csv"
    rows = list(csv.reader(history.open())) if history.exists() else []
    rows.append([datetime.now(timezone.utc).date().isoformat(), commit, f"{percent:.2f}"])
    with history.open("w", newline="") as file:
        csv.writer(file, lineterminator="\n").writerows(rows)
    (folder / "badge.svg").write_text(badge(percent))
    for theme in COLORS:
        (folder / f"trend-{theme}.svg").write_text(trend(rows, theme))
    table = "\n".join(
        f"| `{name}` | {100 * covered / lines:.1f}% | {covered:,} of {lines:,} |"
        for name, (covered, lines) in sorted(summary["files"].items(), key=lambda one: one[1][0] / one[1][1])
    )
    (folder / "README.md").write_text(f"""# Test coverage: {percent:.1f}%

`cargo test` and the browser test run {summary["covered"]:,} of {summary["lines"]:,} lines of Rust. Tests themselves are not counted.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="trend-dark.svg">
  <img src="trend-light.svg" alt="Coverage over time" width="760">
</picture>

Measured for `{commit}`. GitHub Actions writes this branch after each change to the code in main.

| File | Covered | Lines |
|---|---|---|
{table}
""")


if __name__ == "__main__":
    if sys.argv[1] == "measure":
        print(json.dumps(measure(sys.argv[2:]), separators=(",", ":")))
    else:
        publish(Path(sys.argv[2]), json.load(sys.stdin))
