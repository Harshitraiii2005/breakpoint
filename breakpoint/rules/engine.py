"""The engine (ADR 0002): index the repo, run the file checks on every file (in worker processes when -j asks for
them), then the project phases in order. Which checks run comes from the registry, never from a list here."""

import warnings
from collections.abc import Callable
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any

from breakpoint.core.budget import OverBudget, Sources, arm, watch
from breakpoint.core.context import FileContext, ProjectContext
from breakpoint.core.files import CODE_EXT, CODE_LIMIT, JS_EXT, config_file, list_files, off_limits, read_source
from breakpoint.core.model import Finding
from breakpoint.core.pool import pool_map
from breakpoint.rules.base import ScanBase
from breakpoint.rules.registry import PHASES, Check, checks

Results = tuple[list[Finding], int]


def worker_kinds(suffix: str) -> list[str]:
    """The kinds a file's suffix gives it after the generated-file gate, in run order (WORKER_KINDS)."""
    hits = ("python", suffix == ".py"), ("code", suffix in CODE_EXT), ("js", suffix in JS_EXT), ("go", suffix == ".go")
    return [kind for kind, hit in hits if hit]


def run_checks(ctx: FileContext, todo: list[Check]) -> None:
    for c in todo:
        ctx.emits = c.emits
        c.fn(ctx)


def scan_file(sc: ScanBase, p: Path, src: str) -> Results:
    """The file checks on one file, in a scanner that holds only it (a worker process's)."""
    sc.text[p] = src
    watch()
    try:
        arm(sc.settings.file_budget)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # SyntaxWarnings from ast.parse of the scanned code
            ctx = FileContext(sc, p, src)
            run_checks(ctx, checks("any"))
            if sc.generated(p, src):
                return sc.findings, sc.ignored
            for kind in worker_kinds(p.suffix):
                run_checks(ctx, checks(kind))
    except (Exception, OverBudget) as e:  # one pathological file must not abort the whole scan
        arm(0)
        sc.gave_up(p, e)
    finally:
        arm(0)
    return sc.findings, sc.ignored


class Engine(ScanBase):
    # the module-level function a worker process runs on (root, path, text, trust, file budget, pass budget)
    worker: Callable[[tuple[Any, ...]], Results]

    def index(self) -> list[str]:
        """Read every listed file into self.text; returns the ones left out as data, assets or bundles."""
        self.files = list_files(self.root, self.exclude, self.trust)
        self.names = {p.name for p in self.files}
        self.text, other = Sources(self.settings.file_budget, self.settings.pass_budget), list[str]()
        closed = {p: why for p in self.files if (why := off_limits(self.root, p))}
        self.files = [p for p in self.files if p not in closed]
        for p in [*closed, *self.files]:
            s, problem = (None, closed[p]) if p in closed else read_source(p)
            if s is not None and len(s) <= CODE_LIMIT:
                self.text[p] = s
                if problem:
                    self.add("INFO", "BREAKPOINT-ENCODING", p, 0, f"File {problem}")
                continue
            if s is not None:  # too big for code checks; a committed key in a bundle or dump still counts
                problem = self.oversized(p, s)
            if problem:
                self.skipped(p, problem, other, p in closed, config_file(self.rel(p), s))
        return other

    def oversized(self, p: Path, s: str) -> str:
        """The checks that also run on a file too big for the code checks; returns why the rest didn't."""
        self.text[p] = s
        try:
            arm(self.settings.file_budget)
            run_checks(FileContext(self, p, s), [c for c in checks("any") if c.oversized])
        except (Exception, OverBudget) as e:  # one oversized file must not abort the whole scan
            arm(0)
            self.gave_up(p, e)
        finally:
            arm(0)
        del self.text[p]
        self.lines.pop(p, None)
        return (
            f"is {len(s) / 1e6:.1f} MB, over the {CODE_LIMIT // 10**6} MB limit for code checks; "
            f"only the secrets check ran"
        )

    def run_workers(self, jobs: int) -> int:
        """The file checks on every file, in worker processes when jobs > 1; returns how many files never came back."""
        budgets = self.settings.file_budget, self.settings.pass_budget
        items = [(self.root, p, s, self.trust, *budgets) for p, s in self.text.budgeted()]
        parallel = jobs > 1 and len(items) >= self.settings.parallel_min
        self.phase(
            f"secrets + code analysis ({len(items)} files, {jobs if parallel else 1} process{'es' if parallel else ''})"
        )
        results, missing = None, 0
        if parallel:
            try:
                results, missing = pool_map(self.worker, items, jobs, self.settings.worker_timeout)
            except (OSError, BrokenProcessPool):  # sandboxed CI without multiprocessing: fall back to serial
                results = None
        for fs, ignored in results if results is not None else map(self.worker, items):
            self.ignored += ignored
            for f in fs:
                self.push(f)
        return missing

    def run_static(self, jobs: int = 1) -> None:
        watch()
        self.phase("indexing repository")
        other = self.index()
        if other:  # data, assets, minified bundles: one summary, not one finding per image or archive
            self.add(
                "INFO",
                "BREAKPOINT-SKIPPED",
                None,
                0,
                f"{len(other)} non-source, binary or minified files were not "
                f"fully scanned: {', '.join(other[:5])}{', ...' if len(other) > 5 else ''}",
            )
        self.stats["files"] = len(self.text)

        missing = self.run_workers(jobs)
        if missing:
            self.end_early(missing)
            return
        project = ProjectContext(self)
        for phase, label in PHASES.items():
            if label:
                self.phase(label)
            for c in checks(phase):
                project.emits = c.emits
                self.guarded(c.fn, project)
        self.stats["routes"] = len(self.routes)
        self.stats["calls"] = len(self.calls)
