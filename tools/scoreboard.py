"""The 10 maintainability criteria of QUALITY_LOG.md, measured on this checkout, printed as a Markdown scoreboard.
Run with the dev venv's Python (requirements-dev.txt): the tools are called as `python -m radon|mypy|ruff|coverage`.
Reports only; it never fails (CI publishes the output to the job summary).

usage: .dev/bin/python tools/scoreboard.py > scoreboard.md"""

import hashlib
import json
import os
import re
import subprocess
import sys
import sysconfig
import tempfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "breakpoint"  # the Phase 1 package; until it exists, the single module is measured


def run(*cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, **kw)


def tool(name, *args, **kw):
    return run(sys.executable, "-m", name, *args, **kw)


def sources():
    """The code we maintain: the package once it exists (breakpoint_scan.py is then generated from it), and tools/."""
    code = sorted(PKG.rglob("*.py")) if PKG.is_dir() else [ROOT / "breakpoint_scan.py"]
    return code + sorted((ROOT / "tools").glob("*.py"))


def largest(files):
    return max((len(f.read_text().splitlines()), str(f.relative_to(ROOT))) for f in files)


def complexity(files):
    blocks = json.loads(tool("radon", "cc", "-j", *map(str, files)).stdout)

    def walk(bs):  # radon nests methods and closures inside their parent
        for b in bs:
            yield b
            yield from walk(b.get("methods", []))
            yield from walk(b.get("closures", []))

    seen = {}  # and lists a method both at top level and inside its class: count it once
    for path, bs in blocks.items():
        for b in walk(bs):
            if b["type"] in ("function", "method"):
                seen[(path, b.get("classname"), b["name"], b["lineno"])] = b
    fns = sorted(seen.values(), key=lambda b: -b["complexity"])
    return fns, sum(b["complexity"] > 15 for b in fns), sum(b["complexity"] > 25 for b in fns)


def mypy_errors(targets):
    out = tool("mypy", "--strict", "--no-error-summary", *map(str, targets)).stdout
    errors = [ln for ln in out.splitlines() if ": error:" in ln]
    codes = {}
    for ln in errors:
        m = re.search(r"\[([a-z-]+)\]$", ln)
        codes[m[1] if m else "?"] = codes.get(m[1] if m else "?", 0) + 1
    return len(errors), sorted(codes.items(), key=lambda kv: -kv[1])


def ruff(files):
    out = tool("ruff", "check", "--no-cache", "--output-format", "concise", *map(str, files)).stdout
    hits = [ln for ln in out.splitlines() if re.match(r"^\S+:\d+:\d+: ", ln)]
    codes = {}
    for ln in hits:
        c = ln.split(": ", 1)[1].split()[0]
        codes[c] = codes.get(c, 0) + 1
    return len(hits), sorted(codes.items(), key=lambda kv: -kv[1])


def coverage():
    """Branch coverage of the test suite, the CLI subprocesses and pool workers included (via a .pth hook)."""
    with tempfile.TemporaryDirectory() as tmp:
        rc = Path(tmp, "rc")
        source = "breakpoint" if PKG.is_dir() else "breakpoint_scan"
        rc.write_text(
            f"[run]\nbranch = true\nparallel = true\nconcurrency = multiprocessing,thread\n"
            f"source = {source}\ndata_file = {tmp}/.coverage\n"
        )
        pth = Path(sysconfig.get_paths()["purelib"], "zz_breakpoint_cov.pth")
        pth.write_text("import coverage; coverage.process_startup()\n")
        try:
            env = {**os.environ, "COVERAGE_PROCESS_START": str(rc)}
            if PKG.is_dir():
                env["BREAKPOINT_TARGET"] = "package"  # measure breakpoint/ itself, not the generated file
            t = run(sys.executable, "test_breakpoint.py", env=env)
        finally:
            pth.unlink()
        tool("coverage", "combine", f"--rcfile={rc}", "-q")
        report = json.loads(tool("coverage", "json", f"--rcfile={rc}", "-o", "-").stdout)
    passed = {line[3:].strip() for line in t.stdout.splitlines() if line.startswith("ok ")}
    total = report["totals"]["percent_covered"]
    core = [f["summary"] for name, f in report["files"].items() if "/core/" in name.replace("\\", "/")]
    core_pct = None
    if core:
        hit = sum(s["covered_lines"] + s["covered_branches"] for s in core)
        all_ = sum(s["num_statements"] + s["num_branches"] for s in core)
        core_pct = 100 * hit / all_ if all_ else 100.0
    return t.returncode, passed, total, core_pct


def rule_fixtures():
    sys.path.insert(0, str(ROOT))
    import breakpoint_scan

    ids = sorted(breakpoint_scan.rule_ids())
    full = [
        r
        for r in ids
        if (d := ROOT / "tests" / "rules" / r).is_dir() and any(d.glob("positive*")) and any(d.glob("negative*"))
    ]
    return len(ids), len(full)


def ci_times():
    """Wall time of the last 5 completed ci.yml runs on main (needs the gh CLI and GH_TOKEN in CI)."""
    r = run(
        "gh",
        "run",
        "list",
        "--branch",
        "main",
        "--workflow",
        "ci.yml",
        "--status",
        "completed",
        "--limit",
        "5",
        "--json",
        "databaseId,headSha,createdAt,updatedAt,conclusion",
    )
    if r.returncode:
        return None
    t = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))  # noqa: E731
    return [
        (
            x["databaseId"],
            x["headSha"][:7],
            x["conclusion"],
            int((t(x["updatedAt"]) - t(x["createdAt"])).total_seconds()),
        )
        for x in json.loads(r.stdout)
    ]


def rel(p):
    return str(p.relative_to(ROOT))


def row_size(files):
    lines, biggest = largest(files)
    return "Largest module", "≤ 600 lines", f"{lines} (`{biggest}`)", lines <= 600


def row_complexity(fns, over15, over25):
    return (
        "Complexity per function (radon)",
        "≤ 15, none > 25",
        f"{len(fns)} functions: {over15} over 15, {over25} over 25",
        over15 == 0,
    )


def row_mypy(typed, n_mypy):
    """Met only when core/ and engines/ exist and are --strict clean, and rules/ exists with every function
    annotated."""
    missing = [rel(PKG / d) for d in ("core", "engines", "rules") if not (PKG / d).is_dir()]
    untyped = None
    if (PKG / "rules").is_dir():
        untyped = dict(mypy_errors([PKG / "rules"])[1]).get("no-untyped-def", 0)
    measured = f"{n_mypy} errors on {', '.join(map(rel, typed))}"
    measured += f"; not yet: {', '.join(missing)}" if missing else f"; rules/: {untyped} unannotated functions"
    met = not missing and n_mypy == 0 and not untyped
    return "mypy --strict", "clean on core/ and engines/; rules/ typed", measured, met


def row_ruff(n_ruff):
    pinned = "[tool.ruff]" in (ROOT / "pyproject.toml").read_text()
    return (
        "ruff, pinned config",
        "clean",
        f"{n_ruff} findings" + ("" if pinned else " (no pinned config)"),
        pinned and n_ruff == 0,
    )


def row_coverage():
    rc, passed, total, core = coverage()
    core_text = "doesn't exist yet" if core is None else f"{core:.1f}%"
    run_text = "" if rc == 0 else f" (test run exit {rc})"
    return (
        "Branch coverage",
        "≥ 90% overall, ≥ 95% core/",
        f"{total:.1f}% overall; core/ {core_text}{run_text}",
        total >= 90 and core is not None and core >= 95,
    ), passed


def row_mutation():
    why = "rules/ and engines/ don't exist yet" if not (PKG / "rules").is_dir() else "not run yet"
    return "Mutation score (mutmut)", "≥ 80% on rules/ and engines/", f"not measured: {why}", False


def row_fixtures():
    n_rules, n_fixtured = rule_fixtures()
    return "Rules with positive and negative fixtures", "100%", f"{n_fixtured} of {n_rules}", n_fixtured == n_rules > 0


ADD_RULE_TEST = "test_adding_a_rule_is_one_module_and_one_fixture"


def row_add_rule(passed):
    """Met when the criterion-8 test passed in this run (ADR 0002, decision A): in a copy of the repo, one rule module
    and one fixture folder, plus the two generated files, are all a new rule changes."""
    ok = ADD_RULE_TEST in passed
    how = "passed in this run" if ok else "did not pass in this run"
    return "Adding a rule touches ≤ 2 files", "proven via CONTRIBUTING.md", f"`{ADD_RULE_TEST}` {how}", ok


def row_ci(runs):
    if not runs:
        return "CI time", "< 10 min", "not measured (no gh CLI or token)", False
    secs = [r[3] for r in runs]
    return "CI time", "< 10 min", f"{min(secs)} to {max(secs)} s, last {len(runs)} runs on main", max(secs) < 600


def row_docs():
    docs = {f: (ROOT / f).exists() for f in ("CONTRIBUTING.md", "ARCHITECTURE.md", "docs/adr")}
    diagram = docs["ARCHITECTURE.md"] and "```mermaid" in (ROOT / "ARCHITECTURE.md").read_text()
    return (
        "CONTRIBUTING.md, ARCHITECTURE.md with a diagram, ADRs",
        "present",
        ", ".join(f"{f} {'present' if v else 'missing'}" for f, v in docs.items()),
        all(docs.values()) and diagram,
    )


def details(fns, mypy_codes, ruff_codes, runs):
    print("\n### Details\n\nMost complex functions:\n")
    for b in fns[:10]:
        cls = b["classname"] + "." if b.get("classname") else ""
        print(f"- {b['complexity']}: `{cls}{b['name']}` line {b['lineno']}")
    print("\nmypy --strict by code: " + ", ".join(f"{c} {n}" for c, n in mypy_codes[:8]))
    print("\nruff by code: " + ", ".join(f"{c} {n}" for c, n in ruff_codes[:12]))
    if runs:
        print("\nCI runs: " + "; ".join(f"{i} ({s}, {c}) {d} s" for i, s, c, d in runs))


def main():
    files = sources()
    commit = run("git", "rev-parse", "--short", "HEAD").stdout.strip()
    sha = hashlib.sha256((ROOT / "breakpoint_scan.py").read_bytes()).hexdigest()
    versions = "; ".join(tool(n, "--version").stdout.splitlines()[0] for n in ("radon", "mypy", "ruff", "coverage"))
    # mypy --strict targets core/ and engines/ once they exist; until then all the package (or the single file)
    layers = [d for d in (PKG / "core", PKG / "engines") if d.is_dir()]  # mypy fails outright on a missing folder
    typed = layers or [PKG if PKG.is_dir() else files[0]]
    fns, over15, over25 = complexity(files)
    n_mypy, mypy_codes = mypy_errors(typed)
    n_ruff, ruff_codes = ruff(files)
    coverage_row, passed = row_coverage()
    runs = ci_times()
    rows = [
        row_size(files),
        row_complexity(fns, over15, over25),
        row_mypy(typed, n_mypy),
        row_ruff(n_ruff),
        coverage_row,
        row_mutation(),
        row_fixtures(),
        row_add_rule(passed),
        row_ci(runs),
        row_docs(),
    ]
    print(f"## Maintainability scoreboard: {sum(r[3] for r in rows)}/10\n")
    print(f"Commit {commit}, `breakpoint_scan.py` sha256 {sha}. Tools: {versions}.", end=" ")
    print(f"Tests under coverage: {len(passed)} ok.\n")
    print("| # | Criterion | Target | Measured | Met |\n|---|---|---|---|---|")
    for i, (name, target, measured, met) in enumerate(rows, 1):
        print(f"| {i} | {name} | {target} | {measured} | {'**yes**' if met else 'no'} |")
    details(fns, mypy_codes, ruff_codes, runs)
    print("\nCriterion 6 needs rules/ and engines/. Score: one point per criterion met.")


if __name__ == "__main__":
    main()
