"""Mutation testing on the SEALED repos.

usage: python3 benchmark/mutators/run.py select   ->  benchmark/mutations.json  (commit before running)
       python3 benchmark/mutators/run.py run      ->  benchmark/mutation_results.json
       python3 benchmark/mutators/run.py select HOLDOUT                ->  benchmark/holdout_mutations.json
       python3 benchmark/mutators/run.py select HOLDOUT2               ->  benchmark/holdout2_mutations.json
       python3 benchmark/mutators/run.py select HOLDOUT3               ->  benchmark/holdout3_mutations.json
       python3 benchmark/mutators/run.py run SET SCANNER TAG           ->  benchmark/<set>_mutation_results.TAG.json
                 (SET is SEALED or HOLDOUT; the baseline is a scan of the clean repo by the same SCANNER)

A mutation is DETECTED only if the mutated repo has a finding the baseline lacked (compared by fingerprint, so
shifted lines don't count) on the mutated file within 3 lines of the mutated line(s).
"""
import hashlib
import json
import random
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mutators import MUTATORS, candidates  # noqa: E402

B = Path(__file__).resolve().parents[1]
SCANNER = B.parent / "breakpoint_scan.py"
PER_MUTATOR, NEAR = 20, 3


SETS = {"SEALED": ("SEALED", "mutations.json"), "HOLDOUT": ("DEV", "holdout_mutations.json"),  # HOLDOUT is the never-scanned DEV set
        "HOLDOUT2": ("HOLDOUT2", "holdout2_mutations.json"),                                    # holdout2_repos.json, for 1.0.5
        "HOLDOUT3": ("HOLDOUT3", "holdout3_mutations.json"),                                    # holdout3_repos.json web strand, for 1.0.7
        "HOLDOUT4": ("HOLDOUT4", "holdout4_mutations.json"),                                   # holdout4_repos.json, for 1.1.1
        "HOLDOUT5": ("HOLDOUT5", "holdout5_mutations.json")}                                    # holdout5_repos.json, for 1.1.2


def sealed(set_name="SEALED"):
    src = {"HOLDOUT2": "holdout2_repos.json", "HOLDOUT3": "holdout3_repos.json", "HOLDOUT4": "holdout4_repos.json", "HOLDOUT5": "holdout5_repos.json"}.get(set_name, "repos.json")
    return [r for r in json.loads((B / src).read_text())["repos"] if r["set"] == SETS[set_name][0]]


def workdir(repo):
    return B / "work" / repo["name"].replace("/", "__")


def git(d, *args):
    return subprocess.run(["git", *args], cwd=d, check=True, capture_output=True, text=True).stdout


def select(set_name="SEALED"):
    pool = {name: [] for name in MUTATORS}
    for repo in sealed(set_name):
        d = workdir(repo)
        files = sorted(git(d, "ls-files").splitlines())
        for name in MUTATORS:
            pool[name] += [(repo["name"], *site) for site in candidates(d, files, name)]
    muts = []
    for name in MUTATORS:
        rng = random.Random(42)  # fresh per mutator
        picked = rng.sample(pool[name], min(PER_MUTATOR, len(pool[name])))
        for repo, f, line, new in picked:
            old = (workdir({"name": repo}) / f).read_text(encoding="utf-8").splitlines()[line - 1]
            muts.append({"id": f"{name}-{len(muts) % 1000:03d}", "mutator": name, "repo": repo, "file": f,
                         "line": line, "before": old, "after": new, "candidates": len(pool[name])})
    for i, m in enumerate(muts):
        m["id"] = f"m{i:03d}-{m['mutator']}"
    (B / SETS[set_name][1]).write_text(json.dumps(muts, indent=1, ensure_ascii=False) + "\n")
    for name in MUTATORS:
        print(f"{name:18} {len(pool[name]):6} candidates, {min(PER_MUTATOR, len(pool[name])):3} picked")


def scan(d, scanner=SCANNER):
    with tempfile.NamedTemporaryFile(suffix=".json") as t:
        p = subprocess.run([sys.executable, str(scanner), "scan", str(d), "--format", "json", "-o", t.name],
                           capture_output=True, text=True)
        if p.returncode not in (0, 1):
            raise RuntimeError(p.stderr[-2000:])
        return json.loads(Path(t.name).read_text())["findings"]


def run(set_name=None, scanner=None, tag=None):
    if set_name is None:   # the original pre-registered run: frozen build, recorded raw baselines
        frozen = json.loads((B / "env.json").read_text())["scanner_sha256"]
        if hashlib.sha256(SCANNER.read_bytes()).hexdigest() != frozen:
            sys.exit("breakpoint_scan.py differs from the frozen version in env.json")
    scanner = Path(scanner).resolve() if scanner else SCANNER
    muts = json.loads((B / SETS[set_name or "SEALED"][1]).read_text())
    out_path = B / ("mutation_results.json" if set_name is None else f"{set_name.lower()}_mutation_results.{tag}.json")
    done = {r["id"]: r for r in json.loads(out_path.read_text())} if out_path.exists() else {}
    base = {}
    for m in muts:
        if m["id"] in done:
            continue
        d = workdir({"name": m["repo"]})
        if git(d, "status", "--porcelain").strip():
            sys.exit(f"{d} is not clean")
        if m["repo"] not in base:
            if set_name is None:
                raw = B / "raw" / f"{m['repo'].replace('/', '__')}.static.json"
                base[m["repo"]] = Counter(f["fp"] for f in json.loads(raw.read_text())["findings"])
            else:
                base[m["repo"]] = Counter(f["fp"] for f in scan(d, scanner))
        path = d / m["file"]
        text = path.read_text(encoding="utf-8")
        lines = text.split("\n")
        assert lines[m["line"] - 1] == m["before"], m["id"]
        lines[m["line"] - 1] = m["after"]
        path.write_text("\n".join(lines), encoding="utf-8")
        try:
            found = scan(d, scanner)
        finally:
            git(d, "checkout", "--", m["file"])
        now = Counter(f["fp"] for f in found)
        new_fps, lost = now - base[m["repo"]], base[m["repo"]] - now
        span = (m["line"] - NEAR, m["line"] + m["after"].count("\n") + NEAR)
        new = [f for f in found if new_fps.get(f["fp"])]
        near = [f for f in new if f["file"] == m["file"] and span[0] <= f["line"] <= span[1]]
        done[m["id"]] = {"id": m["id"], "mutator": m["mutator"], "repo": m["repo"], "file": m["file"], "line": m["line"],
                         "detected": bool(near), "near": [[f["sev"], f["rule"], f["line"]] for f in near],
                         "new_elsewhere": [[f["sev"], f["rule"], f["file"], f["line"]] for f in new if f not in near][:10],
                         "new_total": sum(new_fps.values()), "lost_total": sum(lost.values())}
        out_path.write_text(json.dumps(list(done.values()), indent=1) + "\n")
        print(f"{m['id']:28} {'DETECTED' if near else 'missed  '} {[r[1] for r in done[m['id']]['near']]}")


if __name__ == "__main__":
    {"select": select, "run": run}[sys.argv[1]](*sys.argv[2:])
