"""What every layer shares: severities and their terminal styles, a finding, a route, a rule's registry entry, and
safe printing of text from the scanned repo."""

import re
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


RANK = {s: i for i, s in enumerate(SEVERITIES)}


# Terminal styles by severity, plus reset/bold/dim/green. One dict, cleared in place by disable_color(), so every
# module that imports it sees the change.
COLOR = {
    "CRITICAL": "\033[1;97;41m",
    "HIGH": "\033[1;91m",
    "MEDIUM": "\033[93m",
    "LOW": "\033[96m",
    "INFO": "\033[90m",
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "green": "\033[92m",
}


def disable_color() -> None:
    for k in COLOR:
        COLOR[k] = ""


@dataclass
class Finding:
    sev: str
    rule: str
    file: str
    line: int
    msg: str
    fix: str = ""
    fp: str = ""  # stable fingerprint (survives line shifts): baselines, SARIF


@dataclass
class Route:
    method: str
    path: str
    file: Path
    line: int
    floating: bool = False  # mounted under a prefix built elsewhere: match a call by suffix


@dataclass(frozen=True)
class Rule:
    """One rule's registry entry. docs/rules.md is generated from RULES (tools/rules_doc.py)."""

    severity: str  # the highest severity it reports; context (tests, a missing guard, ...) can lower it
    cwe: int | None  # CWE number; None when no weakness class fits (tool status, code health, test quality)
    description: str  # what it finds
    fix: str  # how to fix it


UNPRINTABLE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\ud800-\udfff\U000e0000-\U000e01ef]"
)


def plain(s: object) -> str:
    """Text from the scanned repo, safe to print: control, reordering and invisible characters are shown as escapes, and
    nothing in it reads as a CI command (GitHub acts on a line that starts with ::, and on ##[ or ##vso[ anywhere)."""
    s = UNPRINTABLE.sub(lambda m: m[0].encode("unicode_escape").decode(), str(s))
    return re.sub(r"##(?=[\w.-]*\[)", "# #", re.sub(r"^\s*::", ": :", s))
