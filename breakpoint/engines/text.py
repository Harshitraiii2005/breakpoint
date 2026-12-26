"""Text-level lexing shared by the language engines: comments and strings blanked, brackets matched, arguments
split, tag characters decoded."""

import functools
import itertools
import re
from collections.abc import Iterable, Iterator, Sequence
from typing import TypeVar

T = TypeVar("T")

# Comments and string literals, so code rules never fire on text inside them ("eval (" in a log message).
# Quoted strings stop at a newline, so a misread (regex literal, JSX apostrophe) blanks one line at most.
# Known limit: ${...} inside template literals is blanked along with the template text.
_CMT = r"//[^\n]*|/\*[\s\S]*?(?:\*/|$)|"


_Q = r""""(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|"""


TOKEN_RX = {
    "js": re.compile(_CMT + _Q + r"`(?:\\.|[^`\\])*`?"),
    "go": re.compile(_CMT + _Q + r"`[^`]*`?"),
    "rs": re.compile(_CMT + r'"(?:\\.|[^"\\])*"?'),  # no '...': lifetimes
    "py": re.compile(r"#[^\n]*|" + r'''"""[\s\S]*?(?:"""|$)|\'\'\'[\s\S]*?(?:\'\'\'|$)|''' + _Q[:-1]),
}


# One file is viewed by many checks, and project checks walk every file in turn, so an LRU smaller than the file count
# misses on every call (an LRU of 8 missed 61,593 of 106,456 lookups on the regression corpus; 22,999 were distinct).
# Kept until VIEWS_BUDGET characters, then new files are computed but not kept: under looping access that still hits
# for the kept share, where an evicting LRU would hit for none. The largest corpus scan needs 23.6 M characters.
# ponytail: one budget for the whole process (kept files stay until it exits); a per-scan cache if a process
# ever runs many large scans.
VIEWS_BUDGET = 64_000_000
_views_kept: dict[tuple[str, str], tuple[str, str]] = {}
_views_chars = 0


def views(src: str, lang: str) -> tuple[str, str]:
    """(code, code+strings): src with strings+comments / comments only blanked, line structure intact. Equal inputs
    give the same tuple object while it is kept."""
    global _views_chars
    key = (src, lang)
    kept = _views_kept.get(key)
    if kept is not None:
        return kept
    out = _views(src, lang)
    size = 0 if out[0] is src else 2 * len(src)
    if _views_chars + size <= VIEWS_BUDGET:
        _views_kept[key] = out
        _views_chars += size
    return out


def _views(src: str, lang: str) -> tuple[str, str]:
    rx = TOKEN_RX.get(lang)
    if rx is None:
        return src, src

    def blank(m: re.Match[str]) -> str:  # whitespace kept, so lines never shift
        return re.sub(r"\S", " ", m[0])

    return rx.sub(blank, src), rx.sub(lambda m: blank(m) if m[0][0] in "/#" else m[0], src)


def looks_random(v: str) -> bool:
    """A value a person or machine generated as a secret, not a word, name, URL or template: letters and digits,
    or long and mixed-case without being CamelCase words."""
    if re.search(r"://|^[/.~]|[{}$%<>]", v):
        return False
    return bool(re.search(r"\d", v) and re.search(r"[A-Za-z]", v)) or (
        len(v) >= 16
        and bool(re.search(r"[a-z]", v) and re.search(r"[A-Z]", v))
        and not re.fullmatch(r"(?:[A-Z][a-z]+)+", v)
    )


@functools.lru_cache(maxsize=8)
def parens(code: str) -> dict[int, int]:
    """ "(" -> its ")", for a whole file in one pass; other brackets don't count."""
    out: dict[int, int] = {}
    stack: list[int] = []
    for m in re.finditer(r"[()]", code):
        if m[0] == "(":
            stack.append(m.start())
        elif stack:
            out[stack.pop()] = m.start()
    return out


def close_paren(code: str, i: int, cap: int = 20000) -> int:
    """Index just past the ')' that closes the call whose '(' sits before i (code has strings blanked)."""
    at, tries = code.rfind("(", 0, i), 50
    while (
        at >= 0 and parens(code).get(at, i) < i and (tries := tries - 1)
    ):  # closed again before i: not the one around it
        at = code.rfind("(", 0, at)
    return min(parens(code).get(at, i + 299) + 1, i + cap, len(code))  # an unclosed one ends soon after


def rel_in_tag(raw: Sequence[str], i: int) -> bool:
    """rel=noopener/noreferrer anywhere in the (possibly multi-line) tag around line i."""
    lo, hi = i - 1, i - 1
    while lo > max(0, i - 8) and "<" not in raw[lo]:
        lo -= 1
    while hi < min(len(raw) - 1, i + 7) and ">" not in raw[hi]:
        hi += 1
    return bool(re.search(r"noopener|noreferrer", "\n".join(raw[lo : hi + 1])))


def joined(s: str) -> str:
    """The same, with a line break inside a paragraph read as a space (same length): a sentence split over lines is
    still
    one sentence. A blank line, a list item, a heading, a quote, a table row or a code fence starts a new one, and code
    (fenced or indented) is left as it is."""
    parts = re.split(r"(?m)(^[ \t]*(?:```|~~~)[^\n]*\n[\s\S]*?^[ \t]*(?:```|~~~)[^\n]*$)", s)
    return "".join(
        x
        if i % 2
        else re.sub(
            r"(?<=\S)[ \t]*\n(?![ \t]*(?:\n|[-*+>#|]|\d+[.)]\s|```|~~~)|(?: {4}|\t))", lambda m: " " * len(m[0]), x
        )
        for i, x in enumerate(parts)
    )


def snip(s: object, n: int = 90) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[:n] + "..."


def decode_tags(s: str) -> str:
    """U+E0020-U+E007E mirror printable ASCII: tag characters are a hidden copy of the text."""
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007E)


ARG_TOKEN = re.compile(r"[,(\[{]")


@functools.lru_cache(maxsize=8)
def brackets(code: str) -> dict[int, int]:
    """open bracket -> its closing bracket, for a whole file in one pass (code has strings blanked)."""
    out: dict[int, int] = {}
    stack: list[tuple[str, int]] = []
    for m in re.finditer(r"[()\[\]{}]", code):
        c = m.group(0)
        if c in "([{":
            stack.append((c, m.start()))
        elif stack and stack[-1][0] == {")": "(", "]": "[", "}": "{"}[c]:
            out[stack.pop()[1]] = m.start()
    return out


def first(it: Iterable[T], n: int = 500) -> Iterator[T]:
    """At most n matches: a hand-written file never has more routes, sinks or tags; a bundle or a hostile file can."""
    return itertools.islice(it, n)


def closes(code: str, i: int) -> int:
    """Index of the bracket that closes the one at i; an unclosed one ends soon after (broken or truncated code)."""
    return brackets(code).get(i, min(len(code), i + 300))


def split_args(code: str, strs: str, i: int) -> list[tuple[int, str]]:
    """The arguments of the call whose "(" ends at i, as (start, text) split at top-level commas (code has strings
    blanked)."""
    out: list[tuple[int, str]] = []
    end, last, j = closes(code, i - 1), i, i
    while m := ARG_TOKEN.search(code, j, end):
        if m.group(0) == ",":
            out.append((last, strs[last : m.start()]))
            last = j = m.end()
            if len(out) >= 40:
                break
        else:
            j = closes(code, m.start()) + 1
    if strs[last:end].strip():
        out.append((last, strs[last:end]))
    return out
