"""Draw the labelling sample from the SEALED --deps runs, exactly as PROTOCOL.md states.

usage: python3 benchmark/sample.py   ->  benchmark/labels_private.csv (labels filled in by hand afterwards)
"""
import csv
import json
import math
import random
from pathlib import Path

B = Path(__file__).resolve().parent
BUDGET, CRIT_CAP, SPOT = 50, 15, 0.20
COLS = ["repo", "rule", "severity", "file", "line", "message", "label", "reason", "spot_check", "withhold"]


def sample_repo(findings, budget=BUDGET, crit_cap=CRIT_CAP):
    rng = random.Random(42)  # fresh per repo, so one repo's sample never depends on another's
    pop = {s: sorted((f for f in findings if f["sev"] == s), key=lambda f: (f["rule"], f["file"], f["line"]))
           for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    crit = pop["CRITICAL"] if len(pop["CRITICAL"]) <= crit_cap else rng.sample(pop["CRITICAL"], crit_cap)
    budget, alloc = budget - len(crit), {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    while budget and any(alloc[s] < len(pop[s]) for s in alloc):  # equal split; unused share moves on
        for s in alloc:
            if budget and alloc[s] < len(pop[s]):
                alloc[s] += 1
                budget -= 1
    return crit + [f for s in alloc for f in rng.sample(pop[s], alloc[s])]


def main():
    rows = []
    for repo in json.loads((B / "repos.json").read_text())["repos"]:
        if repo["set"] != "SEALED":
            continue
        raw = B / "raw" / f"{repo['name'].replace('/', '__')}.deps.json"
        for f in sample_repo(json.loads(raw.read_text())["findings"]):
            rows.append({"repo": repo["name"], "rule": f["rule"], "severity": f["sev"], "file": f["file"], "line": f["line"],
                         "message": f["msg"], "label": "", "reason": "", "spot_check": "", "withhold": ""})
    for i in random.Random(42).sample(range(len(rows)), math.ceil(SPOT * len(rows))):
        rows[i]["spot_check"] = "random"
    with open(B / "labels_private.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, COLS)
        w.writeheader()
        w.writerows(rows)
    print(len(rows), "findings sampled,", sum(r["spot_check"] == "random" for r in rows), "flagged for spot-check")


if __name__ == "__main__":
    main()
