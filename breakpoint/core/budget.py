"""The CPU-time budget: one slow or crashing file is reported, never a stalled or aborted scan."""

import signal
from collections.abc import Iterator
from pathlib import Path
from types import FrameType

WATCHED = hasattr(signal, "setitimer")  # not on Windows: there the patterns' own bounds are the only limit


class OverBudget(BaseException):
    """The time budget ran out. Not an Exception, so a rule that tolerates bad input can't swallow it."""


def out_of_time(_signum: int, _frame: FrameType | None) -> None:
    raise OverBudget


def arm(seconds: float) -> None:
    """Start (or with 0, stop) the budget. CPU time, so a busy machine doesn't cause false alarms; it fires again every
    second,
    in case the first signal lands where Python drops exceptions. `re` notices signals, so one stuck pattern stops
    too."""
    if WATCHED:
        signal.setitimer(signal.ITIMER_VIRTUAL, seconds, 1.0 if seconds else 0)


def watch() -> None:
    """Install the handler; False where that's impossible (Windows, or not the main thread)."""
    global WATCHED
    if WATCHED:
        try:
            signal.signal(signal.SIGVTALRM, out_of_time)
        except ValueError:
            WATCHED = False


class Sources(dict[Path, str]):
    """path -> text. Looping over budgeted() gives each file its own budget and passes over the ones a check already
    failed on."""

    def __init__(self, file_budget: float, pass_budget: float) -> None:
        super().__init__()
        self.skip: set[Path] = set()
        self.file_budget, self.pass_budget = file_budget, pass_budget

    def budgeted(self) -> Iterator[tuple[Path, str]]:
        """Like items(), but arms the file budget before each file and the pass budget once the loop is done."""
        for p, src in self.items():
            if p not in self.skip:
                arm(self.file_budget)
                yield p, src
        arm(self.pass_budget)
