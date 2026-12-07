"""Precision on the SEALED sample: per severity, per rule, per repo. Writes precision.json and the public labels.csv.

usage: python3 benchmark/precision.py

Two kinds of number:
- sample precision (per severity, per rule): labelled findings only, Wilson 95% interval.
- population estimate (per severity, per repo, overall): the sample is stratified by repo x severity with equal
  allocation, so each stratum is weighted by how many findings it really has. 95% interval from the stratified
  variance with finite-population correction, using Agresti-Coull p~ so a 0/n or n/n stratum still adds variance.
Strict counts UNCLEAR as FP; lenient leaves UNCLEAR out. INFO was not sampled and is not in any number.
"""
import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

B = Path(__file__).resolve().parent
SEVS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
Z = 1.96


def wilson(k, n):
    if not n:
        return None
    p, d = k / n, 1 + Z * Z / n
    c, h = (p + Z * Z / (2 * n)) / d, Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return [max(0.0, round(c - h, 4)), min(1.0, round(c + h, 4))]


def tally(rows, lenient):
    rows = [r for r in rows if not (lenient and r["label"] == "UNCLEAR")]
    return sum(r["label"] == "TP" for r in rows), len(rows)


def sample_stat(rows):
    out = {}
    for mode in ("strict", "lenient"):
        k, n = tally(rows, mode == "lenient")
        out[mode] = {"tp": k, "n": n, "precision": round(k / n, 4) if n else None, "ci95": wilson(k, n)}
    return out


def stratified(strata, lenient):
    """strata: list of (N_population, labelled rows). Returns estimate, ci95, N."""
    strata = [(N, tally(rows, lenient)) for N, rows in strata if N]
    total = sum(N for N, _ in strata)
    if not total or any(n == 0 for _, (_, n) in strata):
        return None
    est = sum(N * k / n for N, (k, n) in strata) / total
    var = 0.0
    for N, (k, n) in strata:
        pt = (k + 2) / (n + 4)
        var += (N / total) ** 2 * pt * (1 - pt) / n * max(0.0, 1 - n / N)
    h = Z * math.sqrt(var)
    return {"precision": round(est, 4), "ci95": [round(max(0, est - h), 4), round(min(1, est + h), 4)], "population": total}


def main():
    private = (B / "labels_private.csv").exists()     # a reproducer has only the public copy; estimates need no file/line
    rows = list(csv.DictReader(open(B / ("labels_private.csv" if private else "labels.csv"))))
    assert all(r["label"] in ("TP", "FP", "UNCLEAR") for r in rows), "unlabelled rows left"
    pop = {}
    for repo in json.loads((B / "repos.json").read_text())["repos"]:
        if repo["set"] == "SEALED":
            fs = json.loads((B / "raw" / f"{repo['name'].replace('/', '__')}.deps.json").read_text())["findings"]
            pop[repo["name"]] = Counter(f["sev"] for f in fs)
    by = defaultdict(list)
    for r in rows:
        by[(r["repo"], r["severity"])].append(r)

    res = {"n_labels": len(rows), "labels": dict(Counter(r["label"] for r in rows)),
           "population_by_repo": {k: dict(v) for k, v in pop.items()},
           "info_not_sampled": sum(c["INFO"] for c in pop.values())}
    res["population_estimate"] = {mode: {
        "overall": stratified([(pop[r][s], by[(r, s)]) for r in pop for s in SEVS], mode == "lenient"),
        "by_severity": {s: stratified([(pop[r][s], by[(r, s)]) for r in pop], mode == "lenient") for s in SEVS},
        "by_repo": {r: stratified([(pop[r][s], by[(r, s)]) for s in SEVS], mode == "lenient") for r in pop},
    } for mode in ("strict", "lenient")}
    res["sample_by_severity"] = {s: sample_stat([r for r in rows if r["severity"] == s]) for s in SEVS}
    rules = sorted({r["rule"] for r in rows})
    res["sample_by_rule"] = {rule: sample_stat([r for r in rows if r["rule"] == rule]) for rule in rules}
    res["rules_under_80_strict"] = sorted(
        (rule for rule, v in res["sample_by_rule"].items() if v["strict"]["precision"] < 0.8),
        key=lambda rule: (res["sample_by_rule"][rule]["strict"]["precision"], -res["sample_by_rule"][rule]["strict"]["n"]))
    res["spot_check"] = sum(bool(r["spot_check"]) for r in rows)
    (B / "precision.json").write_text(json.dumps(res, indent=1) + "\n")

    if private:
        with open(B / "labels.csv", "w", newline="") as fh:  # public copy: withheld rows lose file and line
            w = csv.DictWriter(fh, list(rows[0].keys()))
            w.writeheader()
            for r in rows:
                w.writerow({**r, "file": "[withheld until disclosed]", "line": ""} if r["withhold"] else r)

    pe = res["population_estimate"]
    print(f"labels: {res['labels']}  spot-check flagged: {res['spot_check']}  INFO not sampled: {res['info_not_sampled']}")
    for mode in ("strict", "lenient"):
        o = pe[mode]["overall"]
        print(f"\n{mode}: overall {o['precision']:.1%} {o['ci95']} (population {o['population']})")
        for s in SEVS:
            e, sm = pe[mode]["by_severity"][s], res["sample_by_severity"][s][mode]
            print(f"  {s:8} estimate {e['precision']:.1%} {e['ci95']}  sample {sm['tp']}/{sm['n']} = {sm['precision']:.1%} {sm['ci95']}")
    print("\nper repo (strict estimate):")
    for r, e in pe["strict"]["by_repo"].items():
        print(f"  {r:34} {e['precision']:.1%} {e['ci95']}  population {e['population']}")
    print("\nper rule (sample, strict):")
    for rule, v in sorted(res["sample_by_rule"].items(), key=lambda kv: (kv[1]["strict"]["precision"], -kv[1]["strict"]["n"])):
        s = v["strict"]
        print(f"  {rule:26} {s['tp']:3}/{s['n']:<3} {s['precision']:6.1%} {s['ci95']}")


if __name__ == "__main__":
    main()
