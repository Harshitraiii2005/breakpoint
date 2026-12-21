"""Release gate. On every push and pull request (--plan), the release plan must agree with itself:
  __version__ is listed in RELEASES_PLANNED.md, and CHANGELOG.md's latest version heading is __version__.
On a version tag, before anything is uploaded, that plan check runs too, and the tag may publish only if:
  1. the tag is vX.Y.Z and X.Y.Z equals breakpoint_scan.__version__,
  2. X.Y.Z is listed in RELEASES_PLANNED.md (the maintainer's written approval), and
  3. the tagged commit is on main.
The `pypi` environment's required reviewer is the second, human gate; this one fails before it is even asked.

usage: python tools/check_release.py --plan
       python tools/check_release.py TAG [MAIN_REF]      (MAIN_REF defaults to origin/main)"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def planned_versions(text):
    """Versions in the table rows of RELEASES_PLANNED.md: lines starting with '| X.Y.Z |'."""
    return set(re.findall(r"(?m)^\|\s*(\d+\.\d+\.\d+)\s*\|", text))


def source_version(text):
    m = re.search(r'(?m)^__version__ = "([^"]+)"', text)
    return m[1] if m else None


def changelog_version(text):
    """The latest released version: the first '## X.Y.Z' heading of CHANGELOG.md."""
    m = re.search(r"(?m)^##\s+(\d+\.\d+\.\d+)\b", text)
    return m[1] if m else None


def plan_problems(version, planned, changelog):
    """Every way __version__, RELEASES_PLANNED.md and CHANGELOG.md disagree; empty when they agree."""
    out = []
    if version not in planned:
        out.append(f"__version__ {version!r} is not listed in RELEASES_PLANNED.md: plan the release there first")
    if changelog != version:
        out.append(f"CHANGELOG.md's latest version heading is {changelog!r}, not __version__ {version!r}")
    return out


def problems(tag, version, planned, on_main):
    """Every reason this tag must not publish; empty when it may."""
    out = []
    m = re.fullmatch(r"v(\d+\.\d+\.\d+)", tag)
    if not m:
        return [f"tag {tag!r} is not vX.Y.Z"]
    if m[1] != version:
        out.append(f"tag {tag} does not match __version__ {version!r}")
    if m[1] not in planned:
        out.append(
            f"{m[1]} is not listed in RELEASES_PLANNED.md: "
            "a release needs the maintainer's written approval there first"
        )
    if not on_main:
        out.append(f"the commit tagged {tag} is not on main")
    return out


def main(argv):
    version = source_version((ROOT / "breakpoint_scan.py").read_text())
    planned = planned_versions((ROOT / "RELEASES_PLANNED.md").read_text())
    found = plan_problems(version, planned, changelog_version((ROOT / "CHANGELOG.md").read_text()))
    tag = argv[1]
    if tag != "--plan":
        main_ref = argv[2] if len(argv) > 2 else "origin/main"
        on_main = subprocess.run(["git", "merge-base", "--is-ancestor", "HEAD", main_ref], cwd=ROOT).returncode == 0
        found += problems(tag, version, planned, on_main)
    for p in found:
        print(f"release check: {p}", file=sys.stderr)
    if not found:
        print(
            "release check: plan agrees"
            if tag == "--plan"
            else f"release check: {tag} may publish (pending the pypi environment's approval)"
        )
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
