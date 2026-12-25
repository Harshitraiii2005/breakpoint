"""Complexity can't regress: fail if this checkout has more functions over 15 or over 25 (radon, counted as the
scoreboard counts them) than BASE, a commit (main, or a pull request's base). Run with the dev venv's Python.

usage: .dev/bin/python tools/complexity_check.py BASE"""

import io
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scoreboard import ROOT, complexity, sources


def main(base):
    _, over15, over25 = complexity(sources())
    with tempfile.TemporaryDirectory() as tmp:
        archive = subprocess.run(
            ["git", "archive", base, "breakpoint", "tools"], cwd=ROOT, capture_output=True, check=True
        )
        with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as t:
            t.extractall(tmp, filter="data")
        root = Path(tmp)
        _, b15, b25 = complexity(sorted((root / "breakpoint").rglob("*.py")) + sorted((root / "tools").glob("*.py")))
    print(f"functions over 15: {over15} (base {b15}); over 25: {over25} (base {b25})")
    if over15 > b15 or over25 > b25:
        print("COMPLEXITY REGRESSED: split the new or grown function (tools/scoreboard.py lists the most complex)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
