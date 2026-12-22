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
    worker_timeout: float = 900.0  # seconds with no worker finishing a chunk (32 files x 10 s budget, and slack)
    parallel_min: int = 200  # fewer files than this scan in one process: start-up would cost more than it saves
