"""Which line rules can match anywhere in a file, decided once per file from literals their patterns require.

needs(rx) reads the pattern's parse tree for strings one of which every match must contain: the longest literal run in
a sequence, the union over a branch's alternatives, the body of a group or of a repeat taken at least once. A part it
can't read (a class, a group that changes flags, a back reference) requires nothing. If none of those strings is in a
text, no line of it can match, since every line is a substring of its text. A case-insensitive pattern is gated only
by ASCII literals on ASCII text, where its matching is plain ASCII case folding."""

import functools
import importlib
import re
from collections.abc import Callable, Sequence
from typing import Any

_parser = importlib.import_module("re._parser")  # the stdlib's own pattern parser (sre_parse before 3.11)
sre = importlib.import_module("re._constants")

Needs = tuple[frozenset[str], bool]  # (one of these must be in the text, compare case-insensitively)


def _needs_node(op: Any, av: Any, icase: bool) -> frozenset[str] | None:
    """What one node that isn't a literal requires: a group's or a once-or-more repeat's body, any of a branch's."""
    if op is sre.SUBPATTERN and not av[1] and not av[2]:  # (group, add_flags, del_flags, pattern)
        return _needs_seq(av[3], icase)
    if op is sre.ATOMIC_GROUP:
        return _needs_seq(av, icase)
    if op in (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT) and av[0] >= 1:
        return _needs_seq(av[2], icase)
    if op is sre.BRANCH:
        alts = [_needs_seq(alt, icase) for alt in av[1]]  # each is None or non-empty
        return frozenset(s for a in alts if a for s in a) if all(alts) else None
    return None


def _needs_seq(items: Any, icase: bool) -> frozenset[str] | None:
    found: list[frozenset[str]] = []
    run: list[str] = []
    for op, av in items:
        if op is sre.LITERAL and (not icase or av < 128):
            run.append(chr(av).lower() if icase else chr(av))
            continue
        if run:
            found.append(frozenset({"".join(run)}))
            run = []
        part = _needs_node(op, av, icase)
        if part:
            found.append(part)
    if run:
        found.append(frozenset({"".join(run)}))
    return max(found, key=lambda f: min(map(len, f)), default=None)  # the set whose shortest string is longest


@functools.cache
def needs(rx: re.Pattern[str]) -> Needs | None:
    """Strings one of which is in every text rx matches in, or None when its pattern doesn't say."""
    try:
        tree = _parser.parse(rx.pattern, rx.flags)
    except Exception:  # an internal parser: anything it can't do means no gate
        return None
    icase = bool(tree.state.flags & re.IGNORECASE)
    found = _needs_seq(tree, icase)
    return (found, icase) if found else None


def may_match(rx: re.Pattern[str], text: str, lowered: dict[int, str]) -> bool:
    """False only when rx can't match in any part of text. lowered caches text.lower() by id for the caller."""
    n = needs(rx)
    if n is None:
        return True
    found, icase = n
    if icase:
        if not text.isascii():
            return True
        text = lowered.setdefault(id(text), text.lower())
    return any(s in text for s in found)


Row = Sequence[Any]


def live_rules(rules: list[Row], text_of: Callable[[str], str]) -> list[Row]:
    """The rules (pattern first, rule ID third) that can match in the text text_of(rule ID) gives."""
    lowered: dict[int, str] = {}
    return [r for r in rules if may_match(r[0], text_of(r[2]), lowered)]


def live_in(rows: Sequence[Row], text: str, at: int) -> list[Row]:
    """The rows, in order, whose pattern (row[at]) can match in text."""
    lowered: dict[int, str] = {}
    return [r for r in rows if may_match(r[at], text, lowered)]
