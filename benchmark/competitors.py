"""Phase 2C: the same tests, run with Semgrep (p/default), Bandit and ESLint (eslint-plugin-security).

usage: python3 benchmark/competitors.py mutations  ->  competitor_mutations.json
       python3 benchmark/competitors.py repos      ->  raw/<repo>.<tool>.json (local), competitor_results.json
       python3 benchmark/competitors.py sample     ->  labels_competitors_private.csv (30 per tool, seed 42)

Mutations: every tool here works file by file, so each mutation's original and mutated file are copied to
work/mut2c/<id>/{a,b}/<path> and each tool runs once over that tree. DETECTED uses breakpoint's rule: a finding
in the mutated file, within 3 lines of the mutated line(s), whose key (rule, message, stripped source line) the
original file lacks.
"""
import csv
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

B = Path(__file__).resolve().parent
TOOLS = B / "work" / "tools"
SEMGREP, BANDIT = TOOLS / "venv/bin/semgrep", TOOLS / "venv/bin/bandit"
ESLINT = TOOLS / "eslint/run.mjs"  # copied from benchmark/eslint_run.mjs, so it resolves the local node_modules
NEAR = 3
INVALID = {"m090-param-to-fstring", "m095-param-to-fstring"}  # mutator bug: the mutated Go does not compile
PY = {".py"}
JS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
SRC = PY | JS | {".go", ".vue", ".svelte"}


def sh(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)


def versions():
    return {"semgrep": sh(SEMGREP, "--version").stdout.strip(), "semgrep_config": "p/default",
            "bandit": sh(BANDIT, "--version").stdout.split()[1],
            "eslint": json.loads((TOOLS / "eslint/node_modules/eslint/package.json").read_text())["version"],
            "eslint-plugin-security": json.loads((TOOLS / "eslint/node_modules/eslint-plugin-security/package.json").read_text())["version"],
            "typescript-eslint": json.loads((TOOLS / "eslint/node_modules/typescript-eslint/package.json").read_text())["version"]}


def run_tools(target, out_prefix, no_git_ignore=False):
    """Run the three tools over target; return {tool: [(abs_path, line, rule, msg)]} and {tool: seconds}."""
    found, secs = {}, {}
    t = time.time()
    p = sh(SEMGREP, "scan", "--config", "p/default", "--json", "-o", f"{out_prefix}.semgrep.json", "--metrics=off",
           "--quiet", "--timeout", "30", *(["--no-git-ignore"] if no_git_ignore else []), target,
           env={**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"})
    secs["semgrep"] = round(time.time() - t, 1)
    data = json.loads(Path(f"{out_prefix}.semgrep.json").read_text())
    found["semgrep"] = [(str(Path(target, r["path"]) if not os.path.isabs(r["path"]) else r["path"]), r["start"]["line"],
                         r["check_id"], r["extra"]["message"]) for r in data["results"]]
    t = time.time()
    sh(BANDIT, "-r", target, "-f", "json", "-o", f"{out_prefix}.bandit.json", "-q")
    secs["bandit"] = round(time.time() - t, 1)
    data = json.loads(Path(f"{out_prefix}.bandit.json").read_text())
    found["bandit"] = [(str(Path(r["filename"]).resolve()), r["line_number"], r["test_id"], r["issue_text"]) for r in data["results"]]
    shutil.copy(B / "eslint_run.mjs", ESLINT)
    t = time.time()
    p = sh("node", ESLINT, target, f"{out_prefix}.eslint.json")
    assert p.returncode == 0, p.stderr[-2000:]
    secs["eslint"] = round(time.time() - t, 1)
    data = json.loads(Path(f"{out_prefix}.eslint.json").read_text())
    found["eslint"] = [(r["file"], m["line"], m["rule"], m["msg"]) for r in data for m in r["messages"] if m["rule"]]
    found["eslint_parse_errors"] = sum(any(m["fatal"] for m in r["messages"]) for r in data)
    return found, secs


def line_text(path, line, cache={}):
    if path not in cache:
        try:
            cache[path] = Path(path).read_text(encoding="utf-8", errors="replace").split("\n")
        except OSError:
            cache[path] = []
    lines = cache[path]
    return lines[line - 1].strip() if 0 < line <= len(lines) else ""


def mutations():
    muts = json.loads((B / "mutations.json").read_text())
    tree = B / "work" / "mut2c"
    shutil.rmtree(tree, ignore_errors=True)
    for m in muts:
        src = B / "work" / m["repo"].replace("/", "__") / m["file"]
        text = src.read_text(encoding="utf-8")
        lines = text.split("\n")
        assert lines[m["line"] - 1] == m["before"], m["id"]
        for side, body in (("a", text), ("b", "\n".join(lines[:m["line"] - 1] + [m["after"]] + lines[m["line"]:]))):
            dst = tree / m["id"] / side / m["file"]
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(body, encoding="utf-8")
    found, secs = run_tools(tree.resolve(), B / "work" / "mut2c-out", no_git_ignore=True)
    results = []
    for m in muts:
        row = {"id": m["id"], "mutator": m["mutator"], "repo": m["repo"], "file": m["file"], "line": m["line"]}
        span = (m["line"] - NEAR, m["line"] + m["after"].count("\n") + NEAR)
        for tool in ("semgrep", "bandit", "eslint"):
            side = {s: str((tree / m["id"] / s / m["file"]).resolve()) for s in "ab"}
            keyed = {s: [(f, (f[2], f[3], line_text(f[0], f[1]))) for f in found[tool] if f[0] == side[s]] for s in "ab"}
            new = Counter(k for _, k in keyed["b"]) - Counter(k for _, k in keyed["a"])
            near = [f for f, k in keyed["b"] if new.get(k) and span[0] <= f[1] <= span[1]]
            row[tool] = {"detected": bool(near), "near": [[f[2], f[1]] for f in near]}
        results.append(row)
    summary = {}
    for tool in ("semgrep", "bandit", "eslint"):
        per = {}
        for r in results:
            per.setdefault(r["mutator"], [0, 0])
            per[r["mutator"]][0] += r[tool]["detected"]
            per[r["mutator"]][1] += 1
        summary[tool] = {"detected": sum(v[0] for v in per.values()), "n": len(results), "by_mutator": per,
                         "detected_valid_only": sum(r[tool]["detected"] for r in results if r["id"] not in INVALID),
                         "n_valid_only": len(results) - len(INVALID)}
    (B / "competitor_mutations.json").write_text(json.dumps(
        {"versions": versions(), "seconds": secs, "eslint_parse_errors": found["eslint_parse_errors"],
         "summary": summary, "results": results}, indent=1) + "\n")
    for tool, s in summary.items():
        print(tool, s["detected"], "/", s["n"], {k: f"{v[0]}/{v[1]}" for k, v in s["by_mutator"].items() if v[0]})


def kloc(d):
    files = sh("git", "ls-files", cwd=d).stdout.splitlines()
    out = Counter()
    for f in files:
        ext = Path(f).suffix
        if ext in SRC:
            try:
                n = (d / f).read_bytes().count(b"\n")
            except OSError:
                continue
            out["all"] += n
            out["py" if ext in PY else "js" if ext in JS else "other"] += n
    return {k: round(v / 1000, 1) for k, v in out.items()}


def repos():
    sealed = [r for r in json.loads((B / "repos.json").read_text())["repos"] if r["set"] == "SEALED"]
    out = B / "competitor_results.json"
    res = json.loads(out.read_text()) if out.exists() else {"versions": versions(), "repos": {}}
    for r in sealed:
        if r["name"] in res["repos"]:
            continue
        slug = r["name"].replace("/", "__")
        d = (B / "work" / slug).resolve()
        assert sh("git", "rev-parse", "HEAD", cwd=d).stdout.strip() == r["sha"], r["name"]
        assert not sh("git", "status", "--porcelain", cwd=d).stdout.strip(), f"{d} is not clean"
        found, secs = run_tools(d, B / "raw" / slug)
        with open(B / "raw" / "SHA256SUMS", "a") as sums:
            for tool in ("semgrep", "bandit", "eslint"):
                f = B / "raw" / f"{slug}.{tool}.json"
                sums.write(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n")
        bp = json.loads((B / "raw" / f"{slug}.static.json").read_text())["findings"]
        res["repos"][r["name"]] = {"kloc": kloc(d), "seconds": secs, "eslint_parse_errors": found["eslint_parse_errors"],
                                   "findings": {"breakpoint_static": len(bp), **{t: len(found[t]) for t in ("semgrep", "bandit", "eslint")}},
                                   "rules": {t: Counter(f[2] for f in found[t]).most_common(15) for t in ("semgrep", "bandit", "eslint")}}
        out.write_text(json.dumps(res, indent=1) + "\n")
        print(r["name"], res["repos"][r["name"]]["findings"], secs)


def sample():
    sealed = [r for r in json.loads((B / "repos.json").read_text())["repos"] if r["set"] == "SEALED"]
    rows = []
    for tool in ("semgrep", "bandit", "eslint"):
        pop = []
        for r in sealed:
            slug = r["name"].replace("/", "__")
            d = (B / "work" / slug).resolve()
            data = json.loads((B / "raw" / f"{slug}.{tool}.json").read_text())
            if tool == "semgrep":
                items = [(r["path"], r["start"]["line"], r["check_id"], r["extra"]["message"]) for r in data["results"]]
            elif tool == "bandit":
                items = [(r["filename"], r["line_number"], r["test_id"], r["issue_text"]) for r in data["results"]]
            else:
                items = [(x["file"], m["line"], m["rule"], m["msg"]) for x in data for m in x["messages"] if m["rule"]]
            pop += [(r["name"], str(Path(p).resolve().relative_to(d)) if os.path.isabs(p) else p, line, rule, msg)
                    for p, line, rule, msg in items]
        pop.sort()
        for repo, f, line, rule, msg in random.Random(42).sample(pop, min(30, len(pop))):
            rows.append({"tool": tool, "repo": repo, "rule": rule, "file": f, "line": line, "message": msg[:300],
                         "label": "", "reason": "", "population": len(pop)})
    with open(B / "labels_competitors_private.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(len(rows), "rows")


def estimate():
    """Sample precision per tool (Wilson 95%) + the public labels file. No competitor TP is a code-level weakness to withhold."""
    from precision import wilson
    rows = list(csv.DictReader(open(B / "labels_competitors_private.csv")))
    assert all(r["label"] in ("TP", "FP", "UNCLEAR") for r in rows), "label every row first"
    out = {}
    for tool in ("semgrep", "bandit", "eslint"):
        r = [x for x in rows if x["tool"] == tool]
        k = sum(x["label"] == "TP" for x in r)
        out[tool] = {"tp": k, "n": len(r), "precision": round(k / len(r), 4), "ci95": wilson(k, len(r)),
                     "population": int(r[0]["population"]), "by_rule": dict(Counter(f"{x['rule']} {x['label']}" for x in r))}
    (B / "competitor_precision.json").write_text(json.dumps(out, indent=1) + "\n")
    with open(B / "labels_competitors.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(json.dumps({t: (v["tp"], v["n"], v["ci95"]) for t, v in out.items()}))


if __name__ == "__main__":
    {"mutations": mutations, "repos": repos, "sample": sample, "estimate": estimate}[sys.argv[1]]()
