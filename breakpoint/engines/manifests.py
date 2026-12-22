"""Dependency manifests and lockfiles: (ecosystem, name, version) for each pinned dependency, and its line."""

import json
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path

Dep = tuple[str, str, str]  # (ecosystem, name, version)

MANIFESTS = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "Pipfile.lock",
    "composer.lock",
    "Gemfile.lock",
    "go.mod",
}


BAD_MANIFEST = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)


def parse_manifest(p: Path) -> list[Dep]:
    """(ecosystem, name, version) for every pinned dependency in a lockfile or manifest; [] for any other file."""
    deps = read_manifest(p)
    if not all(isinstance(x, str) for d in deps for x in d):
        raise TypeError("a name or version is not text")
    return deps


def read_manifest(p: Path) -> list[Dep]:
    n = p.name
    if n not in MANIFESTS and not (n.startswith("requirements") and n.endswith(".txt")):
        return []
    if p.stat().st_size > 64_000_000:
        raise ValueError("larger than 64 MB")
    src = p.read_text(encoding="utf-8")
    if n in ("package-lock.json", "npm-shrinkwrap.json"):
        d = json.loads(src)
        if "packages" in d:  # lockfile v2/v3: flat
            return [
                ("npm", k.rpartition("node_modules/")[2], v["version"])
                for k, v in d["packages"].items()
                if "node_modules/" in k and "version" in v and not v.get("link")
            ]
        out: list[Dep] = []
        stack = [d.get("dependencies") or {}]  # lockfile v1: nested tree
        while stack:
            for name, v in stack.pop().items():
                if "version" in v:
                    out.append(("npm", name, v["version"]))
                stack.append(v.get("dependencies") or {})
        return out
    if n == "yarn.lock":  # classic and berry: '"name@range":' header, then a version line
        out = []
        for block in src.split("\n\n"):
            h = re.search(r'^"?(@?[^@"\s,]+)@', block, re.M)
            v = re.search(r'^[ \t]+version:?\s+"?([^"\s]+)', block, re.M)
            if h and v:
                out.append(("npm", h.group(1), v.group(1)))
        return out
    if n == "pnpm-lock.yaml":  # v5 '/name/1.0.0:', v6 '/name@1.0.0:', v9 'name@1.0.0:'
        return [
            ("npm", m.group(1), m.group(2))
            for m in re.finditer(r"^  '?/?((?:@[^/\s']+/)?[^@/\s']+)[@/](\d[^\s:'(]*)", src, re.M)
        ]
    if n in ("poetry.lock", "uv.lock", "Cargo.lock"):
        eco = "crates.io" if n == "Cargo.lock" else "PyPI"
        return [(eco, x["name"], x["version"]) for x in tomllib.loads(src).get("package", []) if "version" in x]
    if n == "Pipfile.lock":
        d = json.loads(src)
        return [
            ("PyPI", k, v["version"].lstrip("="))
            for sec in ("default", "develop")
            for k, v in (d.get(sec) or {}).items()
            if "version" in v
        ]
    if n == "composer.lock":
        d = json.loads(src)
        return [
            ("Packagist", x["name"], x["version"]) for sec in ("packages", "packages-dev") for x in d.get(sec) or []
        ]
    if n == "Gemfile.lock":
        return [
            ("RubyGems", m.group(1), m.group(2))
            for m in re.finditer(r"^    ([\w.\-]+) \((\d[\w.]*+)[^)\n]*+\)$", src, re.M)
        ]
    if n == "go.mod":
        return [
            ("Go", m.group(1), m.group(2))
            for m in re.finditer(
                r"^[ \t]*(?:require\s+)?([\w\-]++(?:\.[\w\-]++)++/[\w.\-/]++)\s++(v[\w.\-+]+)", src, re.M
            )
        ]
    return [
        ("PyPI", m.group(1), m.group(2))
        for m in re.finditer(  # requirements*.txt: only exact pins are checkable
            r"^[ \t]*([A-Za-z0-9][\w.\-]*)(?:\[[^\]\n]*\])?\s*==\s*([\w.!+\-]+)", src, re.M
        )
    ]


def dep_norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


DEP_INDEX = {  # manifest -> regex whose groups are (name, version) at the entry that pins it
    "package-lock.json": r'node_modules/((?:@[^/"\n]+/)?[^/"\n]+)"\s*:\s*\{[^{}]{0,400}?"version"\s*:\s*"([^"]+)"',
    "yarn.lock": r'(?m)^"?(@?[^@"\s,]+)@[^\n]*\n(?:[ \t]++[^\n]*+\n){0,8}?[ \t]+version:?\s+"?([^"\s]+)',
    "pnpm-lock.yaml": r"(?m)^[ \t]+'?/?((?:@[^/\s']+/)?[^@/\s']+)[@/](\d[^\s:'(]*)",
    "Cargo.lock": r'(?m)^name = "([^"]+)"\s*\nversion = "([^"]+)"',
    "composer.lock": r'"name"\s*:\s*"([^"]+)"\s*,\s*"version"\s*:\s*"v?([^"]+)"',
    "Gemfile.lock": r"(?m)^    ([\w.\-]+) \(([^)\s]+)",
    "go.mod": r"(?m)^[ \t]*(?:require\s+)?([\w\-]++(?:\.[\w\-]++)++/[\w.\-/]++)\s++(v[\w.\-+]+)",
    "Pipfile.lock": r'"([^"]+)"\s*:\s*\{[^{}]{0,400}?"version"\s*:\s*"==([^"]+)"',
}
DEP_INDEX.update(
    {
        "npm-shrinkwrap.json": DEP_INDEX["package-lock.json"],
        "poetry.lock": DEP_INDEX["Cargo.lock"],
        "uv.lock": DEP_INDEX["Cargo.lock"],
    }
)


def dep_index(src: str, manifest: str) -> dict[tuple[str, str], int]:
    """(normalized name, version) -> line of the entry that pins it, built in one pass over the manifest."""
    rx = DEP_INDEX.get(manifest, r"(?im)^[ \t]*([A-Za-z0-9][\w.\-]*)(?:\[[^\]\n]*\])?\s*==\s*([\w.!+\-]+)")
    idx: dict[tuple[str, str], int] = {}
    line, last = 1, 0
    for m in re.finditer(rx, src):  # count to the name itself: ^\s+ may start the match on a blank line above
        line += src.count("\n", last, m.start(1))
        last = m.start(1)
        idx.setdefault((dep_norm(m.group(1)), m.group(2)), line)
    return idx


def dep_line(src: str, idx: Mapping[tuple[str, str], int], name: str, ver: str) -> int:
    """Line of the entry that pins name@ver, not just the first mention of the name; 0 if not found."""
    if (dep_norm(name), ver) in idx:
        return idx[(dep_norm(name), ver)]
    pos = next(
        (
            k
            for k in (
                src.find(f'node_modules/{name}"'),
                src.find(f'"{name}"'),
                src.find(f"{name}@"),
                src.find(f"{name}=="),
                src.find(name),
            )
            if k >= 0
        ),
        -1,
    )
    return src.count("\n", 0, pos) + 1 if pos >= 0 else 0


def vkey(v: str) -> tuple[int, ...]:
    # NOTE: numeric-tuple version order; ignores pre-release tags, per-ecosystem comparators if that bites
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])
