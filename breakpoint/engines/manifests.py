"""Dependency manifests and lockfiles: (ecosystem, name, version) for each pinned dependency, and its line."""

import functools
import json
import os
import re
import tomllib
import urllib.parse
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TypedDict

from breakpoint.core.net import Response

Dep = tuple[str, str, str]  # (ecosystem, name, version)

BAD_MANIFEST = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)


def parse_manifest(p: Path) -> list[Dep]:
    """(ecosystem, name, version) for every pinned dependency in a lockfile or manifest; [] for any other file."""
    deps = read_manifest(p)
    if not all(isinstance(x, str) for d in deps for x in d):
        raise TypeError("a name or version is not text")
    return deps


def npm_lock(src: str) -> list[Dep]:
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


def yarn_lock(src: str) -> list[Dep]:  # classic and berry: '"name@range":' header, then a version line
    out: list[Dep] = []
    for block in src.split("\n\n"):
        h = re.search(r'^"?(@?[^@"\s,]+)@', block, re.M)
        v = re.search(r'^[ \t]+version:?\s+"?([^"\s]+)', block, re.M)
        if h and v:
            out.append(("npm", h.group(1), v.group(1)))
    return out


def pnpm_lock(src: str) -> list[Dep]:  # v5 '/name/1.0.0:', v6 '/name@1.0.0:', v9 'name@1.0.0:'
    return [
        ("npm", m.group(1), m.group(2))
        for m in re.finditer(r"^  '?/?((?:@[^/\s']+/)?[^@/\s']+)[@/](\d[^\s:'(]*)", src, re.M)
    ]


def toml_lock(eco: str) -> Callable[[str], list[Dep]]:  # poetry.lock, uv.lock, Cargo.lock: [[package]] tables
    return lambda src: [(eco, x["name"], x["version"]) for x in tomllib.loads(src).get("package", []) if "version" in x]


def pipfile_lock(src: str) -> list[Dep]:
    d = json.loads(src)
    return [
        ("PyPI", k, v["version"].lstrip("="))
        for sec in ("default", "develop")
        for k, v in (d.get(sec) or {}).items()
        if "version" in v
    ]


def composer_lock(src: str) -> list[Dep]:
    d = json.loads(src)
    return [("Packagist", x["name"], x["version"]) for sec in ("packages", "packages-dev") for x in d.get(sec) or []]


def gemfile_lock(src: str) -> list[Dep]:
    return [
        ("RubyGems", m.group(1), m.group(2))
        for m in re.finditer(r"^    ([\w.\-]+) \((\d[\w.]*+)[^)\n]*+\)$", src, re.M)
    ]


def go_mod(src: str) -> list[Dep]:
    return [
        ("Go", m.group(1), m.group(2))
        for m in re.finditer(r"^[ \t]*(?:require\s+)?([\w\-]++(?:\.[\w\-]++)++/[\w.\-/]++)\s++(v[\w.\-+]+)", src, re.M)
    ]


def requirements_txt(src: str) -> list[Dep]:  # only exact pins are checkable
    return [
        ("PyPI", m.group(1), m.group(2))
        for m in re.finditer(r"^[ \t]*([A-Za-z0-9][\w.\-]*)(?:\[[^\]\n]*\])?\s*==\s*([\w.!+\-]+)", src, re.M)
    ]


READERS: dict[str, Callable[[str], list[Dep]]] = {
    "package-lock.json": npm_lock,
    "npm-shrinkwrap.json": npm_lock,
    "yarn.lock": yarn_lock,
    "pnpm-lock.yaml": pnpm_lock,
    "poetry.lock": toml_lock("PyPI"),
    "uv.lock": toml_lock("PyPI"),
    "Cargo.lock": toml_lock("crates.io"),
    "Pipfile.lock": pipfile_lock,
    "composer.lock": composer_lock,
    "Gemfile.lock": gemfile_lock,
    "go.mod": go_mod,
}


def read_manifest(p: Path) -> list[Dep]:
    n = p.name
    read = READERS.get(n) or (requirements_txt if n.startswith("requirements") and n.endswith(".txt") else None)
    if read is None:
        return []
    if p.stat().st_size > 64_000_000:
        raise ValueError("larger than 64 MB")
    return read(p.read_text(encoding="utf-8"))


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


OSV_SEV = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}
OSV_TTL = 24 * 3600

OsvJson = dict[str, Any]  # an advisory as api.osv.dev sends it: read only by osv_severity and osv_fixed


class OsvCache(TypedDict):
    q: dict[str, tuple[float, list[str]]]  # "eco|name|version" -> (time, advisory ids)
    v: dict[str, tuple[float, OsvJson]]  # advisory id -> (time, advisory)


def osv_cache_path() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "breakpoint" / "osv.json"


def osv_cache_load() -> OsvCache:
    """OSV answers from the last 24 h: {"q": {"eco|name|version": [time, ids]}, "v": {id: [time, advisory]}}."""
    try:
        c: OsvCache = json.loads(osv_cache_path().read_text(encoding="utf-8"))
        if isinstance(c.get("q"), dict) and isinstance(c.get("v"), dict):
            return c
    except (OSError, ValueError, AttributeError):
        pass
    return {"q": {}, "v": {}}


def osv_cache_save(c: OsvCache, now: float) -> None:
    p = osv_cache_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        kept = {k: {key: e for key, e in c[k].items() if now - e[0] < OSV_TTL} for k in ("q", "v")}
        tmp = p.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(kept), encoding="utf-8")
        os.replace(tmp, p)
    except OSError:  # read-only home in CI: run uncached
        pass


def osv_detail(vid: str, fetch: Callable[..., Response]) -> tuple[str, OsvJson]:
    st, _, b, _ = fetch(
        "GET", f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vid)}", timeout=30, limit=None, retries=2
    )
    try:
        d = json.loads(b) if st == 200 else {}
    except ValueError:
        d = {}
    return vid, d if isinstance(d, dict) else {}


def osv_details(ids: list[str], cache: OsvCache, now: float, fetch: Callable[..., Response]) -> None:
    """Fetch the advisories the cache lacks or holds for over a day."""
    with ThreadPoolExecutor(8) as ex:
        for vid, d in ex.map(
            functools.partial(osv_detail, fetch=fetch),
            [i for i in ids if now - cache["v"].get(i, (0, {}))[0] >= OSV_TTL],
        ):
            if d:  # a failed fetch is retried next run, never cached
                cache["v"][vid] = (now, d)


def osv_severity(advisory: OsvJson) -> str | None:
    return OSV_SEV.get(str((advisory.get("database_specific") or {}).get("severity", "")).upper())


def osv_fixed(advisory: OsvJson, name: str, ver: str) -> list[str]:
    """The advisory's fixed releases above ver, for this package (git ranges aside)."""
    return [
        e["fixed"]
        for a in advisory.get("affected") or []
        if str((a.get("package") or {}).get("name", "")).lower() == name.lower()
        for r in a.get("ranges") or []
        if r.get("type") != "GIT"
        for e in r.get("events") or []
        if "fixed" in e and vkey(e["fixed"]) > vkey(ver)
    ]
