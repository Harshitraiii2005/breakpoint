"""The rule registry (ADR 0002): a rule module declares its rules and registers its checks here when it is imported,
so the engine (rules/engine.py) runs them without a list kept by hand.

- `declare(RULES_X)` adds a module's rule metadata to RULES; an ID declared twice is an error.
- `@file_check(kind, emits)` runs once per file of that kind; `@project_check(phase, emits)` once per scan.
- `@fact(name)` computes a scan-wide value once, on first use (`ProjectContext.fact`).
- A check may report only the rule IDs in its `emits`. LEGACY marks a wrapper around a Scanner method, which reports
  through the scanner itself; a domain's wrappers go when it is converted (rules/legacy_passes.py)."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from breakpoint.core.context import FACTS
from breakpoint.core.model import Rule

RULES: dict[str, Rule] = {}

# File kinds, in the order the engine runs them on one file. Worker kinds come from the suffix (a .py file is "python"
# and "code"); "any" runs before the generated-file gate, the others after it. Deploy kinds come from
# core.files.deploy_kind, at most one per file, inside the deploy phase.
WORKER_KINDS = ("any", "python", "code", "js", "go")
DEPLOY_KINDS = (
    "workflow",
    "jenkins",
    "gitlab",
    "ci-other",
    "dockerfile",
    "compose",
    "terraform",
    "k8s",
    "env",
    "requirements",
    "package-json",
    "pyproject",
)
# Project phases in run order, with the progress line each one prints first.
PHASES = {
    "cross-file": None,
    "api": "API surface + frontend/backend contract",
    "deploy": "deployment, config, dependencies",
    "agents": "AI coding agent files (instructions, hooks, MCP, auto-approve)",
}
assert not PHASES.keys() & {*WORKER_KINDS, *DEPLOY_KINDS}, "checks(where) needs kinds and phases apart"
LEGACY: frozenset[str] = frozenset()

Fn = Callable[[Any], None]


@dataclass(frozen=True)
class Check:
    fn: Fn
    where: str  # a file kind or a phase
    emits: frozenset[str]
    oversized: bool = False  # also runs, in the index phase, on files too big for the code checks


CHECKS: list[Check] = []


def declare(rules: dict[str, Rule]) -> dict[str, Rule]:
    twice = rules.keys() & RULES.keys()
    if twice:
        raise ValueError(f"rule IDs declared twice: {sorted(twice)}")
    RULES.update(rules)
    return rules


def register(where: str, emits: set[str] | frozenset[str], oversized: bool = False) -> Callable[[Fn], Fn]:
    def add(fn: Fn) -> Fn:
        CHECKS.append(Check(fn, where, frozenset(emits), oversized))
        return fn

    return add


def file_check(kind: str, emits: set[str] | frozenset[str], oversized: bool = False) -> Callable[[Fn], Fn]:
    if kind not in WORKER_KINDS + DEPLOY_KINDS:
        raise ValueError(f"unknown file kind {kind!r}")
    return register(kind, emits, oversized)


def project_check(phase: str, emits: set[str] | frozenset[str]) -> Callable[[Fn], Fn]:
    if phase not in PHASES:
        raise ValueError(f"unknown phase {phase!r}")
    return register(phase, emits)


def fact(name: str) -> Callable[[Callable[[Any], Any]], Callable[[Any], Any]]:
    """Register how to compute a fact about the whole scan; checks read it with ProjectContext.fact(name)."""

    def add(fn: Callable[[Any], Any]) -> Callable[[Any], Any]:
        if name in FACTS:
            raise ValueError(f"fact {name!r} registered twice")
        FACTS[name] = fn
        return fn

    return add


def checks(where: str) -> list[Check]:
    return [c for c in CHECKS if c.where == where]
