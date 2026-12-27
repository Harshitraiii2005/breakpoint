"""What a registered check sees of a scan (ADR 0002): a FileContext per file, a ProjectContext per scan. Both are views
of the scanner, which keeps the state."""

from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from breakpoint.core.budget import Sources
from breakpoint.core.settings import Settings


class Scan(Protocol):
    """The scanner state the contexts read (rules.base.ScanBase has it)."""

    root: Path
    settings: Settings
    text: Sources
    files: list[Path]
    names: set[str]

    def rel(self, p: Path | str) -> str: ...
    def is_test(self, p: Path | str) -> bool: ...
    def generated(self, p: Path, src: str) -> bool: ...
    def add(self, sev: str, rule: str, path: Path | None, line: int | None, msg: str, fix: str = "") -> None: ...


FACTS: dict[str, Callable[["ProjectContext"], Any]] = {}  # name -> how to compute it (rules.registry.fact)


class Undeclared(Exception):
    """A check reported a rule ID it didn't declare in emits."""


def declared(emits: frozenset[str], rule: str) -> str:
    if rule not in emits:
        raise Undeclared(f"{rule} is not in this check's emits")
    return rule


class ProjectContext:
    def __init__(self, scan: Scan) -> None:
        self._scan = scan
        self.emits: frozenset[str] = frozenset()  # the running check's, set by the engine
        self._facts: dict[str, Any] = {}

    def fact(self, name: str) -> Any:
        """A registered fact about the whole scan, computed the first time a check asks for it."""
        if name not in self._facts:
            self._facts[name] = FACTS[name](self)
        return self._facts[name]

    @property
    def legacy(self) -> Any:
        """The Scanner, for the wrappers in rules/legacy_passes.py only; it goes with the last of them."""
        return self._scan

    @property
    def root(self) -> Path:
        return self._scan.root

    @property
    def files(self) -> list[Path]:
        """Every listed file, the ones the index didn't read included."""
        return self._scan.files

    @property
    def names(self) -> set[str]:
        return self._scan.names

    @property
    def settings(self) -> Settings:
        return self._scan.settings

    @property
    def text(self) -> Sources:
        return self._scan.text

    def rel(self, p: Path | str) -> str:
        return self._scan.rel(p)

    def is_test(self, p: Path | str) -> bool:
        return self._scan.is_test(p)

    def add(self, sev: str, rule: str, path: Path | None, line: int | None, msg: str, fix: str = "") -> None:
        self._scan.add(sev, declared(self.emits, rule), path, line, msg, fix)


class FileContext:
    def __init__(self, scan: Scan, path: Path, src: str, project: ProjectContext | None = None) -> None:
        self._scan, self._project = scan, project
        self.path, self.src, self.settings = path, src, scan.settings
        self.emits: frozenset[str] = frozenset()

    @property
    def legacy(self) -> Any:
        """The Scanner, for the wrappers in rules/legacy_passes.py only; it goes with the last of them."""
        return self._scan

    @property
    def rel(self) -> str:
        return self._scan.rel(self.path)

    @property
    def project(self) -> ProjectContext:
        """The scan's ProjectContext, in the deploy phase only: a worker process holds one file."""
        if self._project is None:
            raise RuntimeError("a worker-phase file check has no project access")
        return self._project

    def lines(self) -> list[str]:
        return self.src.splitlines()

    def is_test(self) -> bool:
        return self._scan.is_test(self.path)

    def generated(self) -> bool:
        return self._scan.generated(self.path, self.src)

    def add(self, sev: str, rule: str, line: int | None, msg: str, fix: str = "") -> None:
        self._scan.add(sev, declared(self.emits, rule), self.path, line, msg, fix)
