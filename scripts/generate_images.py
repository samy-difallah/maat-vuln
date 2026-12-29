"""Generate the terminal images of the documentation.

Runs each command for real, against the latest snapshot of the user cache,
and writes its output as an SVG into ``docs/assets/terminal/``. The values
change with the feeds, so CI does not check the images: run this again when
the output of a command changes, and review the result.
"""

import io
import os
import shlex
import subprocess
from pathlib import Path

from rich.console import Console
from rich.text import Text

DOCS_DIR = Path(__file__).resolve().parent.parent / "docs"
IMAGES_DIR = DOCS_DIR / "assets" / "terminal"

# File names in the commands are relative to it, as on the Examples page.
EXAMPLES_DIR = DOCS_DIR / "examples"

# Wide enough for a table with components, whose cells would wrap below.
TABLE_WIDTH = "140"

COMMANDS = {
    "rank": "maat rank CVE-2021-44228 CVE-2023-4863 CVE-2021-44832"
    " CVE-2019-10744 CVE-2024-27306 GHSA-xxxx-yyyy-zzzz",
    "rank-scan": "maat rank --input inputs/trivy.json --top 12",
    "explain": "maat explain CVE-2023-4863",
    "explain-vex": "maat explain CVE-2023-44487"
    " --component pkg:golang/golang.org/x/net@v0.7.0"
    " --vex vex/openvex.json",
}


def render(command: str) -> str:
    """Run a command and render it, with its output, as an SVG."""
    result = subprocess.run(
        shlex.split(command),
        cwd=EXAMPLES_DIR,
        env={
            **os.environ,
            "COLUMNS": TABLE_WIDTH,
            "FORCE_COLOR": "1",
            "COLORTERM": "truecolor",
        },
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    text = Text.from_ansi(f"$ {command}\n{result.stdout.rstrip()}")
    lines = text.split()
    for line in lines:
        line.rstrip()
    console = Console(
        record=True,
        file=io.StringIO(),
        width=max(line.cell_len for line in lines),
    )
    console.print(*lines, sep="\n")
    return console.export_svg(title="maat")


def main() -> None:
    """Write every image."""
    IMAGES_DIR.mkdir(parents=True, exist_ok=True)
    for name, command in COMMANDS.items():
        (IMAGES_DIR / f"{name}.svg").write_text(render(command))


if __name__ == "__main__":
    main()
