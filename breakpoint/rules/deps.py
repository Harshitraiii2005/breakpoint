"""Dependency vulnerabilities (--deps): every pinned dependency looked up in api.osv.dev, with a 24 h cache."""

import json
import time
from pathlib import Path

from breakpoint.core.model import RANK, Rule
from breakpoint.engines.manifests import (
    BAD_MANIFEST,
    OSV_TTL,
    Dep,
    OsvCache,
    OsvJson,
    dep_index,
    dep_line,
    osv_cache_load,
    osv_cache_save,
    osv_details,
    osv_fixed,
    osv_severity,
    parse_manifest,
    vkey,
)
from breakpoint.rules.base import ScanBase

RULES_DEPS = {
    "DEP-VULN": Rule(
        "CRITICAL", 1395, "A pinned dependency with known vulnerabilities in OSV.", "Upgrade to a fixed version."
    ),
}


def dep_severity(ids: list[str], info: dict[str, OsvJson]) -> str:
    known = [s for s in (osv_severity(info[i]) for i in ids) if s]
    return min(known, key=RANK.__getitem__) if known else "HIGH"  # unrated advisory: assume it matters


def dep_fix(name: str, ver: str, ids: list[str], info: dict[str, OsvJson]) -> str:
    """Per advisory, the lowest fixed release above ours; the highest of those clears them all."""
    need: list[str] = []
    unfixed = 0
    for i in ids:
        fx = osv_fixed(info[i], name, ver)
        if fx:
            need.append(min(fx, key=vkey))
        else:
            unfixed += 1
    return (
        (f"Upgrade to {max(need, key=vkey)} or later" if need else "No fixed release published: replace or mitigate")
        + (f" ({unfixed} of the advisories have no fix yet)" if need and unfixed else "")
        + f"; https://osv.dev/vulnerability/{ids[0]}"
    )


def manifest_text(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


class DepsChecks(ScanBase):
    def manifest_deps(self) -> dict[Dep, Path]:
        """(ecosystem, name, version) -> the manifest it came from."""
        deps: dict[Dep, Path] = {}
        for p in self.files:
            try:
                for d in parse_manifest(p):
                    deps.setdefault(d, p)
            except BAD_MANIFEST as e:
                self.add(
                    "MEDIUM",
                    "BREAKPOINT-CHECK-FAILED",
                    p,
                    0,
                    f"Could not parse dependency manifest ({type(e).__name__}: {e}); its packages were NOT checked",
                )
        return deps

    def osv_query(self, todo: list[Dep], cache: OsvCache, now: float) -> bool:
        """Ask OSV which advisories affect each dependency, into the cache. False (and reported) if OSV failed."""
        for i in range(0, len(todo), 1000):  # OSV batch limit
            batch = todo[i : i + 1000]
            body = json.dumps(
                {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in batch]}
            )
            st, _, b, _ = self.settings.http(
                "POST",
                "https://api.osv.dev/v1/querybatch",
                body,
                {"Content-Type": "application/json"},
                timeout=60,
                limit=None,
                retries=2,
            )
            try:
                results = json.loads(b)["results"] if st == 200 else None
            except (ValueError, KeyError):
                results = None
            if results is None:
                self.add(
                    "MEDIUM",
                    "BREAKPOINT-CHECK-FAILED",
                    None,
                    0,
                    f"OSV lookup failed ({st or b[:120]}); dependency CVEs were NOT checked",
                )
                return False
            # NOTE: ignores OSV next_page_token (only packages with 1000+ advisories hit it)
            for dep, res in zip(batch, results, strict=False):
                cache["q"]["|".join(dep)] = (now, sorted(v["id"] for v in res.get("vulns") or []))
        return True

    def check_deps(self) -> None:
        self.phase("dependency vulnerabilities (api.osv.dev)")
        deps = self.manifest_deps()
        self.stats["deps"] = len(deps)
        uniq, cache, now = sorted(deps), osv_cache_load(), time.time()
        todo = [d for d in uniq if now - cache["q"].get("|".join(d), (0, []))[0] >= OSV_TTL]
        if not self.osv_query(todo, cache, now):
            return
        vulns = {d: cache["q"]["|".join(d)][1] for d in uniq if cache["q"]["|".join(d)][1]}
        need = sorted({i for ids in vulns.values() for i in ids})
        osv_details(need, cache, now, self.settings.http)
        osv_cache_save(cache, now)
        info = {i: cache["v"].get(i, (0, {}))[1] for i in need}
        texts: dict[Path, tuple[str, dict[tuple[str, str], int]]] = {}
        for (eco, name, ver), ids in sorted(vulns.items()):
            p = deps[(eco, name, ver)]
            if p not in texts:
                src = manifest_text(p)
                texts[p] = (src, dep_index(src, p.name))
            src, index = texts[p]
            more = f" (+{len(ids) - 4} more)" if len(ids) > 4 else ""
            self.add(
                dep_severity(ids, info),
                "DEP-VULN",
                p,
                dep_line(src, index, name, ver),
                f"{name} {ver} ({eco}) has known vulnerabilities: {', '.join(ids[:4])}{more}",
                dep_fix(name, ver, ids, info),
            )
