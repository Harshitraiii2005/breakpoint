"""Lenient readers for config formats: JSON with comments, HCL blocks, docker-compose services."""

import json
import re


def hcl_blocks(src: str, head: str) -> list[tuple[int, str]]:
    """(line, body) of each HCL block whose header matches `head` (a regex ending before its '{'). Braces are matched
    once with a stack, so the pass is linear; an unclosed block (malformed HCL) is skipped."""
    close: dict[int, int] = {}
    stack: list[int] = []
    out: list[tuple[int, str]] = []
    ln, at = 1, 0
    for m in re.finditer(r"[{}]", src):
        if m.group(0) == "{":
            stack.append(m.start())
        elif stack:
            close[stack.pop()] = m.start()
    for m in re.finditer(head + r"[^{\n]*\{", src):
        ln, at = ln + src.count("\n", at, m.start()), m.start()
        if m.end() - 1 in close:
            out.append((ln, src[m.end() : close[m.end() - 1]]))
    return out


def compose_services(src: str) -> list[tuple[int, str]]:
    """(first line, text) of each service under services:, by indentation."""
    lines = src.splitlines()
    out: list[tuple[int, str]] = []
    start: int | None = None
    ind: int | None = None
    inside = False
    for i, row in enumerate(lines, 1):
        if not row.strip() or row.lstrip().startswith("#"):
            continue
        n = len(row) - len(row.lstrip())
        if n == 0:
            inside = row.startswith("services:")
            if start:
                out.append((start, "\n".join(lines[start - 1 : i - 1])))
            start = None
            continue
        if inside and (ind is None or n == ind) and re.match(r"\s*[\w.-]+\s*:\s*$", row):
            ind = n
            if start:
                out.append((start, "\n".join(lines[start - 1 : i - 1])))
            start = i
    if start:
        out.append((start, "\n".join(lines[start - 1 :])))
    return out


def load_jsonc(src: str) -> object:
    """JSON with // and /* */ comments and trailing commas (VS Code, Cursor and Claude settings allow them). None if
    bad."""
    try:
        return json.loads(src)
    except (ValueError, RecursionError):
        pass
    out = re.sub(r'"(?:\\.|[^"\\\n])*+"?|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)', lambda m: m[0] if m[0][0] == '"' else "", src)
    try:
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", out))
    except (ValueError, RecursionError):
        return None


def as_dict(x: object) -> dict[str, object]:
    """A parsed JSON/TOML value as a table; anything else as an empty one."""
    return x if isinstance(x, dict) else {}


def as_list(x: object) -> list[object]:
    """A parsed JSON/TOML value as a list; anything else as an empty one."""
    return x if isinstance(x, list) else []
