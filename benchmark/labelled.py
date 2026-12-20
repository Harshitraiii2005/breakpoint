"""Post-hoc: which findings labelled on the earlier repos does a build still report?

usage: python3 benchmark/labelled.py SCANNER [-v]     -v lists every FP still reported and every TP lost against 1.1.0

Labels: the six public files plus the private ones when present. Rows without a file (withheld) are skipped.
Repos: work/pinned at the pinned commits, static scan only, so DEP-VULN is left out.
"""
import csv
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

B = Path(__file__).resolve().parent
FILES = ["labels.csv", "labels_posthoc.csv", "holdout_labels.csv", "holdout2_labels.csv", "holdout3_labels.csv", "holdout4_labels.csv"]


def labels():
    out = {}
    for f in FILES:
        for r in csv.DictReader(open(B / f)):
            if r["line"] and r["rule"] != "DEP-VULN":
                out[r["repo"], r["rule"], r["file"], int(r["line"])] = r["label"], r["reason"]
    return out


def scan(scanner):
    got, tmp = set(), B / "work" / "labelled.json"
    for repo in sorted({k[0] for k in labels()}):
        d = B / "work" / "pinned" / repo.replace("/", "__")
        d = d if d.exists() else B / "work" / repo.replace("/", "__")     # holdout 4
        if not d.exists():
            continue
        p = subprocess.run([sys.executable, scanner, "scan", str(d), "--format", "json", "-o", str(tmp)], capture_output=True, text=True)
        assert p.returncode in (0, 1), p.stderr[-800:]
        got |= {(repo, f["rule"], f["file"], f["line"]) for f in json.loads(tmp.read_text())["findings"]}
    return got


def main(scanner, verbose=""):
    old = B / "work" / "breakpoint_scan.v110.py"
    if not old.exists():
        old.write_bytes(subprocess.run(["git", "show", "5ab30e8:breakpoint_scan.py"], cwd=B, check=True, capture_output=True).stdout)
    cache = B / "work" / "labelled_v110.json"
    if not cache.exists():
        cache.write_text(json.dumps(sorted(scan(str(old)))))
    before, after, lab = {tuple(x) for x in json.loads(cache.read_text())}, scan(scanner), labels()
    for name, got in (("1.1.0", before), (scanner, after)):
        print(name, dict(Counter(lab[k][0] for k in lab if k in got)), "findings:", len(got))
    print("removed:", Counter(r for _, r, _, _ in before - after).most_common(), "\nadded:", Counter(r for _, r, _, _ in after - before).most_common())
    if verbose:
        for k in sorted(lab, key=lambda k: (k[1], k)):
            if lab[k][0] == "FP" and k in after or lab[k][0] == "TP" and k in before - after:
                print("FP kept" if lab[k][0] == "FP" else "TP LOST", *k, "|", lab[k][1][:150])


if __name__ == "__main__":
    main(*sys.argv[1:])
