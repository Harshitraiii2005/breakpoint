"""What a scan may be told from outside, instead of module globals: time budgets and the HTTP function (tests inject
a fake one)."""

from collections.abc import Callable
from dataclasses import dataclass

from breakpoint.core.net import Response, http


@dataclass(frozen=True)
class Settings:
    file_budget: float = 10.0  # CPU seconds one file may take in one pass
    pass_budget: float = 60.0  # and the part of a pass that compares files with each other
    http: Callable[..., Response] = http
