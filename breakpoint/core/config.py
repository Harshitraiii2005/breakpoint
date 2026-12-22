"""The repo's .breakpoint.toml, the --diff filter and the baseline file."""

import difflib
import fnmatch
import json
import tomllib
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from breakpoint.core.files import off_limits
from breakpoint.core.model import Finding

CONFIG_KEYS = {"exclude", "disable", "severity", "fail_on", "min_severity", "baseline"}


def str_list(cfg: dict[str, object], key: str) -> list[str]:
    """cfg[key] as a list of strings (default empty); ValueError if it is anything else."""
    v = cfg.get(key, [])
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ValueError(f"{key} must be a list of strings")
    return v


def load_config(root: Path, path: str | Path | None = None, known: set[str] | None = None) -> dict[str, object]:
    """The checked .breakpoint.toml (empty without one). known: every rule ID, so a pattern that matches none is an
    error; None leaves patterns unchecked (a bytecode-only install)."""
    p = Path(path) if path else root / ".breakpoint.toml"
    if not path and (why := off_limits(root.resolve(), root.resolve() / p.name)):
        raise ValueError(f"{p} {why}")
    if not p.is_file():
        if path:
            raise ValueError(f"{p} not found")
        return {}
    cfg: dict[str, object] = tomllib.loads(p.read_text(encoding="utf-8"))
    if set(cfg) - CONFIG_KEYS:  # typos must not silently turn a check off
        raise ValueError(f"unknown keys {sorted(set(cfg) - CONFIG_KEYS)} in {p} (allowed: {sorted(CONFIG_KEYS)})")
    str_list(cfg, "exclude")
    disable, severity = str_list(cfg, "disable"), cfg.get("severity", {})
    if not isinstance(severity, dict):
        raise ValueError('severity must be a table, e.g. [severity] "PY-PRINT" = "LOW"')
    ids = known
    if ids:  # a typo would leave the rule on, or the override off, with no sign
        for key, pats in (("disable", disable), ("severity", severity)):
            for pat in pats:
                if not any(fnmatch.fnmatch(r, pat) for r in ids):  # same matching as when the config is applied
                    near = difflib.get_close_matches(pat.upper(), sorted(ids), n=1)
                    hint = f"; did you mean {near[0]!r}?" if near else ""
                    raise ValueError(f"{key}: {pat!r} matches no rule{hint}")
    return cfg


def in_diff(f: Finding, changed: dict[str, set[int] | None], api_touched: bool) -> bool:
    if f.rule.startswith(("DYN-", "BREAKPOINT-")):  # live results and scanner health always show
        return True
    if f.rule.startswith("CONTRACT-") and api_touched:  # a removed/renamed route breaks callers on untouched lines
        return True
    if f.file not in changed:
        return False
    lines = changed[f.file]
    # line <= 1: file-level findings (no USER in Dockerfile, ...); DEP/AI findings anchor loosely within the file
    return lines is None or f.line <= 1 or f.rule.startswith(("DEP-", "AI")) or f.line in lines


def write_baseline(path: str | Path, findings: Iterable[Finding]) -> int:
    rows = [
        {"fp": f.fp, "rule": f.rule, "file": f.file, "line": f.line, "msg": f.msg}
        for f in sorted(findings, key=lambda f: (f.file, f.line, f.rule))
        if not f.rule.startswith("BREAKPOINT-")
    ]
    Path(path).write_text(
        json.dumps({"tool": "breakpoint", "format": 1, "findings": rows}, indent=1) + "\n", encoding="utf-8"
    )
    return len(rows)


def load_baseline(path: str | Path) -> Counter[str]:
    return Counter(r["fp"] for r in json.loads(Path(path).read_text(encoding="utf-8"))["findings"])
