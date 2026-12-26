"""What every rule module builds on (ADR 0001): a scan's state, adding a finding, and running a check so one bad
file is reported instead of aborting the scan. Domains not yet converted to registered
functions (ADR 0002) subclass ScanBase as mixins; Scanner combines them."""

import hashlib
import itertools
import os
import re
import sys
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import TypeVar

from breakpoint.core.budget import OverBudget, Sources, arm
from breakpoint.core.files import CODE_EXT, is_agent_file, is_generated
from breakpoint.core.model import COLOR, Finding, Route, Rule
from breakpoint.core.settings import Settings

Out = TypeVar("Out")
Item = TypeVar("Item")

# The rules a scan reports about itself: a file or a whole scan it could not finish.
RULES_BASE = {
    "BREAKPOINT-FILE-ERROR": Rule(
        "MEDIUM",
        None,
        "A file a check crashed on; that check's results for the file are incomplete.",
        "Report it; review the file by hand meanwhile.",
    ),
    "BREAKPOINT-CAPPED": Rule(
        "INFO",
        None,
        "A check stopped at its match limit in this file (a hand-written file never reaches it; a bundle or a hostile "
        "file can), so the matches past it were not checked.",
        "Read the rest of the file by hand, or exclude it in .breakpoint.toml if it is generated.",
    ),
    "BREAKPOINT-TIMEOUT": Rule(
        "MEDIUM",
        None,
        "A file the scan ran out of time on before every check finished, or a scan that ended early because its "
        "worker processes stopped responding.",
        "Read the file by hand, or exclude it in .breakpoint.toml if it is generated; rerun a scan that ended early.",
    ),
}


TEST_DIRS = {
    "test",
    "tests",
    "__tests__",
    "spec",
    "e2e",
    "cypress",
    "fixtures",
    "testutil",
    "testutils",
    "testdata",
    "__mocks__",
    ".maestro",
    "playwright",
    "e2e_tests",
    "e2e-tests",
    "integration_tests",
    "integration-tests",
}


def is_test(p: Path) -> bool:
    """p must be relative to the scan root (Scanner.is_test), or a repo under ~/tests/ would be all tests."""
    n = p.name.lower()
    return (
        bool({x.lower() for x in p.parts[:-1]} & TEST_DIRS)
        or n.startswith(("test_", "test-"))
        or n.split(".")[0].endswith("_test")
        or ".test." in n
        or ".spec." in n
        or n == "conftest.py"
    )


LONG_LINES = "were not checked by the line rules"  # the BREAKPOINT-SKIPPED note for a file's over-long lines


class ScanBase:
    def __init__(
        self, root: Path, exclude: Iterable[str] = (), trust: bool = True, settings: Settings | None = None
    ) -> None:
        self.settings = settings or Settings()
        self.trust, self.ignored = trust, 0  # trust: honour the repo's breakpoint-ignore comments and .gitignore
        self.root = root.resolve()
        self.exclude = list(exclude)
        self.findings: list[Finding] = []
        self.seen: set[tuple[str, str, int | None, str]] = set()
        # NOTE: whole repo source held in memory (fine to a few GB); stream per file if monorepos outgrow it
        self.text = Sources(self.settings.file_budget, self.settings.pass_budget)
        self.lines: dict[Path, list[str]] = {}
        self.files: list[Path] = []  # every listed file, incl. lockfiles and binaries
        self.names: set[str] = set()
        self.routes: list[Route] = []
        self.calls: list[tuple[str, str, Path, int]] = []  # (method, path, file, line)
        self.stats: dict[str, int] = {}
        self.ended = False  # the scan stopped early (BREAKPOINT-TIMEOUT): later passes don't run
        self.unread: list[str] = []  # source files the code checks skipped (too big, binary, minified): --untrusted

    # ------------------------------------------------------------ plumbing
    def rel(self, p: Path | str) -> str:
        p = Path(p)
        s, root = str(p), str(self.root)
        prefix = root if root.endswith(os.sep) else root + os.sep  # "/" as root ends with the separator already
        if (
            s.startswith(prefix) and len(s) > len(prefix) and p.is_absolute()
        ):  # the common case, without relative_to's cost
            return s[len(prefix) :].replace(os.sep, "/")
        try:
            return p.relative_to(self.root).as_posix()
        except ValueError:
            try:
                return p.resolve().relative_to(self.root).as_posix()
            except (ValueError, OSError):
                return str(p)

    def add(self, sev: str, rule: str, path: Path | None, line: int | None, msg: str, fix: str = "") -> None:
        f = self.rel(path) if path else "-"
        key = (rule, f, line, msg)
        if key in self.seen:
            return
        code = ""
        src = self.text.get(path) if path else None
        if path and src is not None and line:
            ls = self.lines.get(path)
            if ls is None:
                ls = self.lines[path] = src.splitlines()
            if 0 < line <= len(ls):
                code = ls[line - 1]
                if self.trust and re.search(r"breakpoint[-: ]ignore", code):
                    self.seen.add(key)
                    self.ignored += 1
                    return
        self.seen.add(key)
        fp = hashlib.sha256(f"{rule}|{f}|{msg}|{code.strip()}".encode("utf-8", "surrogatepass")).hexdigest()[:20]
        self.findings.append(Finding(sev, rule, f, line or 0, msg, fix, fp))

    def is_test(self, p: Path | str) -> bool:
        return is_test(Path(self.rel(p)))

    def push(self, f: Finding) -> None:
        key = (f.rule, f.file, f.line, f.msg)
        if key not in self.seen:
            self.seen.add(key)
            self.findings.append(f)

    def phase(self, name: str) -> None:
        print(f"{COLOR['dim']}>{COLOR['reset']} {name}", file=sys.stderr, flush=True)

    def gave_up(self, p: Path | None, e: BaseException, what: str = "analyze this file") -> None:
        if isinstance(e, OverBudget):
            self.add(
                "MEDIUM",
                "BREAKPOINT-TIMEOUT",
                p,
                0,
                f"breakpoint ran out of time before it could fully {what}",
                "Not a clean result: read it by hand, or exclude it in .breakpoint.toml if it is generated",
            )
        else:
            self.add(
                "MEDIUM",
                "BREAKPOINT-FILE-ERROR",
                p,
                0,
                f"breakpoint could not fully {what} ({type(e).__name__}: {e})",
                "Report it; these checks are incomplete",
            )

    def skipped(self, p: Path, problem: str, other: list[str], linked: bool, config: bool = False) -> None:
        """A file the code checks did not read: a LOW finding for a source file, else its name for the one summary of
        data, assets and minified bundles. A source, agent or config file inside the repo (not a link or FIFO) that
        a check would have read whole is unread."""
        if not linked and (p.suffix in CODE_EXT or config or is_agent_file(self.rel(p))):
            self.unread.append(self.rel(p))
        if p.suffix in CODE_EXT and not p.name.endswith(".min.js"):
            self.add(
                "LOW",
                "BREAKPOINT-SKIPPED",
                p,
                0,
                f"Source file {problem}",
                "Split the file, or exclude it in .breakpoint.toml if it is generated",
            )
        else:
            other.append(self.rel(p))

    def first(self, it: Iterable[Item], p: Path, n: int = 500) -> Iterator[Item]:
        """At most n matches; one more means the check stops here, reported as BREAKPOINT-CAPPED (incomplete under
        --untrusted). A caller that stops early never asks for the extra one, so it reports nothing."""
        it = iter(it)
        yield from itertools.islice(it, n)
        if next(it, None) is not None:
            self.add("INFO", "BREAKPOINT-CAPPED", p, 0, f"a check stopped after its first {n} matches in this file")

    def generated(self, p: Path, src: str) -> bool:
        """Code rules skip generated files; the repo can claim that for any file, so --untrusted ignores the claim."""
        return self.trust and is_generated(p, src)

    def incomplete(self) -> bool:
        """For --untrusted: a file not fully checked. A file error, timeout or match cap, a skipped source, agent or
        config file, or over-long lines skipped by the line rules where they are a language's main checks (Python's
        come from its AST, so only a Python file that did not parse counts)."""
        broken = {f.file for f in self.findings if f.rule == "PY-SYNTAX"}
        return bool(self.unread) or any(
            f.rule in ("BREAKPOINT-TIMEOUT", "BREAKPOINT-FILE-ERROR", "BREAKPOINT-CAPPED")
            or (
                f.rule == "BREAKPOINT-SKIPPED"
                and LONG_LINES in f.msg
                and (not f.file.endswith(".py") or f.file in broken)
            )
            for f in self.findings
        )

    def end_early(self, missing: int) -> None:
        """The worker processes stopped responding: report it, and stop the scan here (later passes don't run)."""
        self.add(
            "MEDIUM",
            "BREAKPOINT-TIMEOUT",
            None,
            0,
            f"worker processes stopped responding for {self.settings.worker_timeout:g} s; {missing} files were "
            "not analyzed and the scan ended early",
            "Not a clean result: run it again (-j 1 scans in one process), and report it if it recurs",
        )
        self.stats["not_analyzed"], self.ended = missing, True

    def guarded(self, check: Callable[..., Out], *args: object) -> Out | None:
        """Run a check that reads many files. A file it crashes or stalls on is reported and left out, and the check
        starts over,
        so the other files are still checked (findings are kept once, however often they are found)."""
        routes, calls = len(self.routes), len(self.calls)
        try:
            for _ in range(20):
                try:
                    arm(self.settings.pass_budget)
                    return check(*args)
                except (Exception, OverBudget) as e:
                    arm(0)
                    del self.routes[routes:], self.calls[calls:]
                    bad, tb = None, e.__traceback__
                    while tb:  # the innermost function that was working on a file (they all call it p or q)
                        bad = next(
                            (
                                v
                                for n in ("p", "q")
                                if isinstance(v := tb.tb_frame.f_locals.get(n), Path) and v in self.text
                            ),
                            bad,
                        )
                        tb = tb.tb_next
                    self.gave_up(bad, e, f"run {check.__name__} on this file" if bad else f"run {check.__name__}")
                    if bad is None or bad in self.text.skip:
                        return None
                    self.text.skip.add(bad)
            self.gave_up(None, RuntimeError("too many files failed"), f"run {check.__name__}")
            return None
        finally:
            arm(0)
            self.text.skip.clear()
