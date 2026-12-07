"""Holdout: 1.0.3 (bench-freeze) vs 1.0.4 (holdout-freeze) on the 4 DEV repos, measured once (PROTOCOL.md).
Holdout 2: the same procedure for 1.0.4 vs 1.0.5 (holdout2-freeze) on holdout2_repos.json: add "2" after the command.

usage: python3 benchmark/holdout.py scan      raw/<repo>.holdout.<v103|v104>.deps.json (local, sha256 in raw/SHA256SUMS)
       python3 benchmark/holdout.py sample    labels_holdout_private.csv (pooled, shuffled, no version) +
                                              holdout_key_private.json (which version sampled each row)
       python3 benchmark/holdout.py estimate  holdout_precision.json
Mutation recall: python3 benchmark/mutators/run.py run HOLDOUT <scanner> <v103|v104>, with the scanners scan writes.
"""
import csv
import hashlib
import json
import random
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

B = Path(__file__).resolve().parent
sys.path.insert(0, str(B))
from precision import SEVS, sample_stat, stratified  # noqa: E402
from sample import sample_repo  # noqa: E402

V103 = ("bench-freeze", "c3152300d962140092779b6239755c3d9f2e55f0f5b5c79d9823b9ca0a5fa599")
V104 = ("holdout-freeze", "1971b6cb5bb20ad760407942703f884477f175a835d4e1a7edba05e74e5bb2db")
V105 = ("holdout2-freeze", None)    # sha256 recorded in env.json at the freeze
SET = sys.argv[2] if len(sys.argv) > 2 else ""      # "" = holdout 1, "2" = holdout 2
VERSIONS = {"v104": V104, "v105": V105} if SET else {"v103": V103, "v104": V104}
BUDGET, CRIT_CAP = 25, 8
NAME = f"holdout{SET}"
LABELS, KEY = B / f"labels_{NAME}_private.csv", B / f"{NAME}_key_private.json"


def dev():
    if SET:
        return json.loads((B / "holdout2_repos.json").read_text())["repos"]
    return [r for r in json.loads((B / "repos.json").read_text())["repos"] if r["set"] == "DEV"]


def slug(name):
    return name.replace("/", "__")


def scanner(v):
    """The tagged build, extracted from git and checked against its recorded sha256."""
    tag, sha = VERSIONS[v]
    sha = sha or json.loads((B / "env.json").read_text())["holdout2_scanner_sha256"]
    p = B / "work" / f"breakpoint_scan.{v}.py"
    if not p.exists():
        p.write_bytes(subprocess.run(["git", "show", f"{tag}:breakpoint_scan.py"], cwd=B, check=True, capture_output=True).stdout)
    assert hashlib.sha256(p.read_bytes()).hexdigest() == sha, f"{p} is not {tag}"
    return p


def raw(name, v):
    return B / "raw" / f"{slug(name)}.{NAME}.{v}.deps.json"


def findings(name, v):
    return [f for f in json.loads(raw(name, v).read_text())["findings"] if f["sev"] != "INFO"]


def scan():
    from run_scans import checkout
    for r in dev():
        d = checkout(r)     # clones at the pinned sha if missing; exits if a checkout is elsewhere
        for v in VERSIONS:
            out = raw(r["name"], v)
            if out.exists():
                continue
            p = subprocess.run([sys.executable, str(scanner(v)), "scan", str(d), "--deps", "--format", "json", "-o", str(out)],
                               capture_output=True, text=True)
            assert p.returncode in (0, 1), p.stderr[-1500:]
            with open(B / "raw" / "SHA256SUMS", "a") as sums:
                sums.write(f"{hashlib.sha256(out.read_bytes()).hexdigest()}  {out.name}\n")
            print(f"{r['name']:38} {v} {len(json.loads(out.read_text())['findings'])}")


def sample():
    assert not LABELS.exists(), "the holdout sample is drawn once"
    pooled, key = {}, defaultdict(list)
    for r in dev():
        for v in VERSIONS:
            for f in sample_repo(findings(r["name"], v), BUDGET, CRIT_CAP):
                k = (r["name"], f["rule"], f["file"], f["line"])      # a finding both versions report is labelled once
                pooled.setdefault(k, {"repo": r["name"], "rule": f["rule"], "severity": f["sev"], "file": f["file"],
                                      "line": f["line"], "message": f["msg"], "label": "", "reason": ""})
                key[k].append(v)
    rows = list(pooled.items())
    random.Random(42).shuffle(rows)
    with open(LABELS, "w", newline="") as fh:
        w = csv.DictWriter(fh, ["id", *rows[0][1]])
        w.writeheader()
        w.writerows({"id": i, **row} for i, (_, row) in enumerate(rows))
    KEY.write_text(json.dumps({i: key[k] for i, (k, _) in enumerate(rows)}) + "\n")
    print(len(rows), "rows to label;", {v: sum(v in x for x in key.values()) for v in VERSIONS}, "sampled per version")


def estimate():
    labels = list(csv.DictReader(open(LABELS)))
    assert all(x["label"] in ("TP", "FP", "UNCLEAR") for x in labels), "label every row first"
    key = json.loads(KEY.read_text())
    out = {}
    for v in VERSIONS:
        mine = [x for x in labels for w in key[x["id"]] if w == v]    # one version may sample 2 findings on one line
        strata = defaultdict(list)
        for r in dev():
            pop = findings(r["name"], v)
            for s in SEVS:
                n_pop = sum(f["sev"] == s for f in pop)
                strata[(r["name"], s)] = (n_pop, [x for x in mine if x["repo"] == r["name"] and x["severity"] == s])
        by_rule = defaultdict(list)
        for x in mine:
            by_rule[x["rule"]].append(x)
        out[v] = {mode: {"overall": stratified(list(strata.values()), mode == "lenient"),
                         "by_severity": {s: stratified([x for (_, sv), x in strata.items() if sv == s], mode == "lenient") for s in SEVS},
                         "by_repo": {r["name"]: stratified([x for (n, _), x in strata.items() if n == r["name"]], mode == "lenient")
                                     for r in dev()}}
                  for mode in ("strict", "lenient")}
        out[v]["sample"] = sample_stat(mine)
        out[v]["by_rule"] = {k: sample_stat(x) for k, x in sorted(by_rule.items())}
    (B / f"{NAME}_precision.json").write_text(json.dumps(out, indent=1) + "\n")
    with open(B / f"{NAME}_labels.csv", "w", newline="") as fh:     # public: no holdout TP is a code-level weakness to withhold
        w = csv.DictWriter(fh, [*labels[0], "versions"])
        w.writeheader()
        w.writerows({**x, "versions": " ".join(key[x["id"]])} for x in labels)
    for v in VERSIONS:
        print(v, out[v]["strict"]["overall"], out[v]["sample"]["strict"])


if __name__ == "__main__":
    {"scan": scan, "sample": sample, "estimate": estimate}[sys.argv[1]]()
