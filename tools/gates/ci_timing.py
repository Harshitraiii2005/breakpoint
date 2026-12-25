"""The scan-time gate on a CI runner, so timing doesn't depend on a laptop's power or lid.

Main's built file, the PR's built file and the PR's package each scan the baseline corpus (baseline_v113.py: the 28
regression repos, the hostile corpus default and --untrusted, the two AI Hulud layouts), in a rotating order on the
same runner: round 1 is main, built, package; round 2 is built, package, main; and so on. Each round is judged
against main's run in that same round (a paired ratio), so drift of the runner's speed during the job cancels out.

Pass:  for the built file and the package, the median paired ratio is at most 1.05 for wall time (the sum of the scans'
       own seconds, as gates.sh measures it) and for CPU time (user+sys of the scans).
Noisy: the paired ratios of either variant spread over more than 0.10 (max - min) in wall or CPU time. The gate then
       fails with "NOISY": a run that can't tell 5% apart from noise proves nothing either way.
Also:  the built file's and the package's findings must be identical to the baseline benchmark/BASELINE names in every
       round. Main's findings are reported, not judged (a PR that pins a new baseline changes them).

Scope: a pull request that changes none of SCANNER_PATHS (the scanner, the built file, the timing harness, the
       baseline and the workflow) can't change scan time or findings, so the job records SKIPPED and passes. Any
       other change, an unknown diff or a manual run (workflow_dispatch) runs the full gate.

usage: python3 tools/gates/ci_timing.py MAIN_DIR PR_DIR WORK_DIR OUT_DIR [--rounds N]
       python3 tools/gates/ci_timing.py --scope BASE_SHA PR_DIR OUT_DIR   (prints run=true|false for $GITHUB_OUTPUT)
       python3 tools/gates/ci_timing.py --self-test   (the verdict and scope rules on synthetic input)
Writes OUT_DIR/rounds.json (every run), timing.txt (the verdict) and integrity.txt (commits, runner, power-free note).
Exit 0 pass, 1 slower or findings differ, 3 noisy."""
import argparse
import json
import os
import platform
import resource
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

LIMIT, SPREAD = 1.05, 0.10
VARIANTS = ("main", "built", "package")
# What a scan reads, and what measures it: a change under any of these runs the timing gate (prefix match).
SCANNER_PATHS = ("breakpoint/", "breakpoint_scan.py", "pyproject.toml", "tools/build_single_file.py", "tools/gates/ci_",
                 "benchmark/evidence/", "benchmark/BASELINE", "benchmark/baseline_", "benchmark/holdout5_repos.json",
                 ".github/workflows/")


def needs_timing(changed):
    """True unless every changed path is outside SCANNER_PATHS; an empty or unknown diff (None) runs the gate."""
    return not changed or any(p.startswith(SCANNER_PATHS) for p in changed)


def scope(base, pr_dir, out):
    """Write run=true|false to $GITHUB_OUTPUT; on a skip, timing.txt and the job summary say why."""
    subprocess.run(["git", "fetch", "-q", "--depth=1", "origin", base], cwd=pr_dir)
    r = subprocess.run(["git", "diff", "--name-only", base, "HEAD"], cwd=pr_dir, capture_output=True, text=True)
    changed = r.stdout.split() if r.returncode == 0 else None
    run_it = needs_timing(changed)
    if not run_it:
        verdict = "SKIPPED (no scanner or harness change; scan time can't change)"
    else:
        verdict = "RUN (scanner or harness changed)" if changed else "RUN (no diff to judge)"
    head = f"scope: {len(changed or [])} changed files vs {base}" + ("" if changed is not None else " (diff failed)")
    lines = [head, *(changed or []), "VERDICT: " + verdict]
    print("\n".join(lines))
    if not run_it:
        out.mkdir(parents=True, exist_ok=True)
        (out / "timing.txt").write_text("\n".join(lines) + "\n")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
                f.write("## Scan-time gate (CI)\n\n```\n" + "\n".join(lines) + "\n```\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write(f"run={'true' if run_it else 'false'}\n")


def sha(d):
    r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, capture_output=True, text=True, check=True)
    return r.stdout.strip()


def cpu_model():
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def run(variant, i, main_dir, pr_dir, work, out):
    scanner = {"main": str(main_dir / "breakpoint_scan.py"), "built": str(pr_dir / "breakpoint_scan.py"),
               "package": f"package:{pr_dir}"}[variant]
    dest, scratch = out / f"{variant}_{i}", out / f"scratch_{variant}_{i}"
    shutil.rmtree(dest, ignore_errors=True)
    shutil.rmtree(scratch, ignore_errors=True)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.perf_counter()
    r = subprocess.run([sys.executable, str(pr_dir / "benchmark/evidence/baseline_v113.py"), scanner, str(work),
                        str(scratch), str(dest)], capture_output=True, text=True)
    elapsed = time.perf_counter() - t0
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    shutil.rmtree(scratch, ignore_errors=True)
    (out / f"{variant}_{i}.log").write_text(r.stdout + r.stderr)
    if r.returncode:
        sys.exit(f"{variant} round {i}: harness exit {r.returncode}\n{r.stderr[-2000:]}")
    wall = round(sum(json.loads(p.read_text())["seconds"] for p in dest.rglob("*.json")), 2)
    cpu = round((after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime), 2)
    diff = subprocess.run([sys.executable, str(pr_dir / "benchmark/evidence/findings_diff.py"),
                           str(pr_dir / "benchmark" / (pr_dir / "benchmark/BASELINE").read_text().strip()), str(dest)],
                          capture_output=True, text=True)
    verdict = (diff.stdout.strip().splitlines() or ["(no output)"])[-1]
    print(f"round {i} {variant:8s} wall {wall:8.2f} s  cpu {cpu:8.2f} s  elapsed {elapsed:7.1f} s  {verdict}",
          flush=True)
    return {"variant": variant, "round": i, "wall": wall, "cpu": cpu, "elapsed": round(elapsed, 2),
            "identical": diff.returncode == 0 and "IDENTICAL" in verdict, "findings": verdict}


def judge(runs, rounds):
    by = {(r["variant"], r["round"]): r for r in runs}
    lines, worst = [], 0
    for v in ("built", "package"):
        for metric in ("wall", "cpu"):
            ratios = [by[(v, i)][metric] / by[("main", i)][metric] for i in range(1, rounds + 1)]
            med, spread = statistics.median(ratios), max(ratios) - min(ratios)
            status = "NOISY" if spread > SPREAD else ("SLOWER" if med > LIMIT else "ok")
            worst = max(worst, {"ok": 0, "SLOWER": 1, "NOISY": 3}[status])
            lines.append(f"{v:8s} {metric:4s}: median ratio {med:.3f} ({100 * (med - 1):+.1f}% vs main), "
                         f"spread {spread:.3f}, ratios {[round(x, 3) for x in ratios]}  {status}")
    for v in VARIANTS:
        for metric in ("wall", "cpu"):
            xs = [by[(v, i)][metric] for i in range(1, rounds + 1)]
            lines.append(f"{v:8s} {metric:4s}: {xs}, median {statistics.median(xs):.2f} s")
    bad = [f"{r['variant']}_{r['round']}: {r['findings']}" for r in runs
           if r["variant"] != "main" and not r["identical"]]
    if bad:
        worst = max(worst, 1)
        lines += ["FINDINGS DIFFER from the baseline:", *bad]
    else:
        lines.append(f"findings: built and package IDENTICAL to the baseline in all {2 * rounds} runs")
    main_bad = [f"main_{r['round']}: {r['findings']}" for r in runs if r["variant"] == "main" and not r["identical"]]
    lines.append("main findings (reported only): " + ("; ".join(main_bad) if main_bad else "IDENTICAL in every round"))
    lines.append({0: "VERDICT: PASS", 1: "VERDICT: FAIL (slower than 5% or findings differ)",
                  3: "VERDICT: NOISY (paired ratios spread over 10%; rerun the job)"}[worst])
    return worst, lines


def self_test():
    """The verdict rules on synthetic rounds: equal speed passes (the runner's drift between rounds cancels out in the
    paired ratios), 4% slower passes, 20% or 6% slower fails, ratios spread over 10% fail as noisy, and findings that
    differ from the baseline fail."""

    def runs(built=1.0, package=1.0, drift=(1.0, 1.1, 0.95, 1.2, 1.05), jitter=None, identical=True):
        out = []
        for i, d in enumerate(drift, 1):
            j = (jitter or [1.0] * len(drift))[i - 1]
            for v, f in (("main", 1.0), ("built", built * j), ("package", package)):
                ok = identical or v == "main"
                out.append({"variant": v, "round": i, "wall": 100 * d * f, "cpu": 90 * d * f,
                            "identical": ok, "findings": "IDENTICAL" if ok else "1 differ"})
        return out

    code, lines = judge(runs(), 5)
    assert code == 0 and lines[-1] == "VERDICT: PASS", lines
    assert judge(runs(built=1.04), 5)[0] == 0
    code, lines = judge(runs(built=1.20), 5)
    assert code == 1 and any("built" in x and "SLOWER" in x for x in lines), lines
    assert judge(runs(package=1.06), 5)[0] == 1
    code, lines = judge(runs(jitter=[1.0, 1.12, 0.98, 1.0, 1.0]), 5)
    assert code == 3 and lines[-1].startswith("VERDICT: NOISY"), lines
    code, lines = judge(runs(identical=False), 5)
    assert code == 1 and "FINDINGS DIFFER from the baseline:" in lines, lines
    assert judge(runs(drift=(1.0, 1.1, 0.95)), 3)[0] == 0 and judge(runs(built=1.20, drift=(1.0, 1.1, 0.95)), 3)[0] == 1
    assert not needs_timing(["docs/adr/0002-rule-functions.md", "CONTRIBUTING.md", "test_breakpoint.py"])
    assert not needs_timing(["tools/gates/min_tests", "QUALITY_LOG.md", "benchmark/RELEASE_NOTES.md"])
    for p in ("breakpoint/rules/ci.py", "breakpoint_scan.py", "tools/gates/ci_timing.py", "benchmark/BASELINE",
              "benchmark/baseline_main_da9a499/PIN.txt", "benchmark/evidence/findings_diff.py",
              ".github/workflows/ci.yml", "pyproject.toml"):
        assert needs_timing(["README.md", p]), p
    assert needs_timing([]) and needs_timing(None)
    print("ci_timing self-test: 8 verdict cases and 12 scope cases ok")


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if sys.argv[1:2] == ["--scope"] and len(sys.argv) == 5:
        return scope(sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]))
    ap = argparse.ArgumentParser()
    ap.add_argument("main_dir", type=Path)
    ap.add_argument("pr_dir", type=Path)
    ap.add_argument("work", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--rounds", type=int, default=5)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    main_dir, pr_dir = a.main_dir.resolve(), a.pr_dir.resolve()
    started = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    runs = []
    for i in range(1, a.rounds + 1):
        k = (i - 1) % len(VARIANTS)
        for v in VARIANTS[k:] + VARIANTS[:k]:
            runs.append(run(v, i, main_dir, pr_dir, a.work.resolve(), a.out))
    worst, lines = judge(runs, a.rounds)
    (a.out / "rounds.json").write_text(json.dumps(runs, indent=1) + "\n")
    (a.out / "timing.txt").write_text("\n".join(lines) + "\n")
    ref = os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME") or "local"
    integrity = [
        f"commits: runner {sha(pr_dir)} ({ref}); PR {sha(pr_dir)}; main {sha(main_dir)}",
        f"runner: {os.environ.get('RUNNER_NAME', platform.node())}, {platform.platform()}, {cpu_model()}, "
        f"{os.cpu_count()} CPUs, Python {platform.python_version()}",
        f"run: {started} to {time.strftime('%Y-%m-%d %H:%M:%S %Z')}, {a.rounds} rounds x {len(VARIANTS)} variants, "
        f"rotating order, one job on one runner",
        "power: CI runner (no battery, lid or sleep); the local runner's power checks don't apply here",
        f"workflow run: {os.environ.get('GITHUB_SERVER_URL', '')}/{os.environ.get('GITHUB_REPOSITORY', '')}"
        f"/actions/runs/{os.environ.get('GITHUB_RUN_ID', '-')} (attempt {os.environ.get('GITHUB_RUN_ATTEMPT', '-')})",
    ]
    (a.out / "integrity.txt").write_text("\n".join(integrity) + "\n")
    print("\n".join([*integrity, "", *lines]))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("## Scan-time gate (CI)\n\n```\n" + "\n".join([*integrity, "", *lines]) + "\n```\n")
    sys.exit(worst)


if __name__ == "__main__":
    main()
