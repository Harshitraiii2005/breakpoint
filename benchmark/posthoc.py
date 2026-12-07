"""Post-hoc: 1.0.4 on the SEALED repos, judged with the 1.0.3 labels plus labels for findings 1.0.4 adds.
NOT a blind result: 1.0.4's fixes came from these repos. The blind check is the holdout (PROTOCOL.md).

usage: python3 benchmark/posthoc.py scan      raw/<repo>.v104.deps.json (local, sha256 in raw/SHA256SUMS)
       python3 benchmark/posthoc.py diff      posthoc_diff.json + labels_posthoc_private.csv (new findings to label)
       python3 benchmark/posthoc.py estimate  posthoc_precision.json

Matching a 1.0.3 label to a 1.0.4 finding: same rule, file and message, nearest line (location fixes move lines).
Kept labelled findings are still a random sample of what 1.0.4 kept, so they keep their labels. New findings are
sampled per repo (seed 42, up to 12, INFO excluded) and labelled, and each stratum (repo x severity x kept/new)
is weighted by its population, as in precision.py.
"""
import csv
import hashlib
import json
import random
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

B = Path(__file__).resolve().parent
sys.path.insert(0, str(B))
from precision import wilson  # noqa: E402

SCANNER = B.parent / "breakpoint_scan.py"
SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
NEW_PER_REPO = 12


def sealed():
    return [r for r in json.loads((B / "repos.json").read_text())["repos"] if r["set"] == "SEALED"]


def slug(name):
    return name.replace("/", "__")


def scan():
    for r in sealed():
        out = B / "raw" / f"{slug(r['name'])}.v104.deps.json"
        if out.exists():
            continue
        d = B / "work" / slug(r["name"])
        p = subprocess.run([sys.executable, str(SCANNER), "scan", str(d), "--deps", "--format", "json", "-o", str(out)],
                           capture_output=True, text=True)
        assert p.returncode in (0, 1), p.stderr[-1500:]
        with open(B / "raw" / "SHA256SUMS", "a") as sums:
            sums.write(f"{hashlib.sha256(out.read_bytes()).hexdigest()}  {out.name}\n")
        print(r["name"], len(json.loads(out.read_text())["findings"]))


def load(name, tag):
    return [f for f in json.loads((B / "raw" / f"{slug(name)}.{tag}.json").read_text())["findings"] if f["sev"] != "INFO"]


def match(labels, found):
    """label row -> 1.0.4 finding index or None."""
    by = defaultdict(list)
    for k, f in enumerate(found):
        by[(f["rule"], f["file"], f["msg"])].append(k)
    used, out = set(), {}
    for i, r in enumerate(labels):
        cands = [k for k in by[(r["rule"], r["file"], r["message"])] if k not in used]
        if cands:
            k = min(cands, key=lambda k: abs(found[k]["line"] - int(r["line"])))
            used.add(k)
            out[i] = k
        else:
            out[i] = None
    return out


def diff():
    labels = list(csv.DictReader(open(B / "labels_private.csv")))
    prev = B / "labels_posthoc_private.csv"     # a rescan keeps the labels of findings it still samples
    done = {(x["repo"], x["rule"], x["file"], x["line"], x["message"]): (x["label"], x["reason"])
            for x in (csv.DictReader(open(prev)) if prev.exists() else []) if x["label"]}
    summary, rows, rule_moves = {}, [], defaultdict(Counter)
    for r in sealed():
        old, new = load(r["name"], "deps"), load(r["name"], "v104.deps")
        mine = [x for x in labels if x["repo"] == r["name"]]
        m = match(mine, new)
        for i, x in enumerate(mine):
            rule_moves[x["rule"]][("kept" if m[i] is not None else "removed") + "_" + x["label"]] += 1
        old_keys = Counter((f["rule"], f["file"], f["msg"]) for f in old)
        added = []
        for f in new:
            k = (f["rule"], f["file"], f["msg"])
            if old_keys[k]:
                old_keys[k] -= 1
            else:
                added.append(f)
        summary[r["name"]] = {"old": len(old), "new": len(new), "added": len(added), "removed": sum(old_keys.values()),
                              "added_by_rule": Counter(f["rule"] for f in added).most_common(),
                              "removed_by_rule": Counter(k[0] for k, n in old_keys.items() for _ in range(n)).most_common()}
        added.sort(key=lambda f: (f["rule"], f["file"], f["line"]))
        for f in random.Random(42).sample(added, min(NEW_PER_REPO, len(added))):
            lab, why = done.get((r["name"], f["rule"], f["file"], str(f["line"]), f["msg"]), ("", ""))
            rows.append({"repo": r["name"], "rule": f["rule"], "severity": f["sev"], "file": f["file"], "line": f["line"],
                         "message": f["msg"], "label": lab, "reason": why})
    (B / "posthoc_diff.json").write_text(json.dumps({"repos": summary, "labels_by_rule": {k: dict(v) for k, v in sorted(rule_moves.items())}}, indent=1) + "\n")
    with open(B / "labels_posthoc_private.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for name, x in summary.items():
        print(f"{name:28} {x['old']:5} -> {x['new']:5}  +{x['added']} -{x['removed']}")
    for rule, c in sorted(rule_moves.items()):
        if c.get("removed_TP") or c.get("removed_FP") or c.get("removed_UNCLEAR"):
            print(f"  {rule:26} {dict(c)}")
    print(len(rows), "new findings sampled,", sum(not x["label"] for x in rows), "still to label")


def labels_file(name):
    """The private file where it exists; a reproducer has the public copy (withheld rows lack file/line, so they
    count as removed: a slightly lower estimate than the published one)."""
    return B / (f"{name}_private.csv" if (B / f"{name}_private.csv").exists() else f"{name}.csv")


def estimate():
    labels = list(csv.DictReader(open(labels_file("labels"))))
    new_labels = list(csv.DictReader(open(labels_file("labels_posthoc"))))
    assert all(x["label"] in ("TP", "FP", "UNCLEAR") for x in new_labels), "label every row first"
    strata = []     # (repo, sev, population, tp, n)
    for r in sealed():
        old, new = load(r["name"], "deps"), load(r["name"], "v104.deps")
        mine = [x for x in labels if x["repo"] == r["name"]]
        m = match(mine, new)
        kept_idx = {k for k in m.values() if k is not None}
        old_keys = Counter((f["rule"], f["file"], f["msg"]) for f in old)
        is_new = []
        for f in new:
            k = (f["rule"], f["file"], f["msg"])
            is_new.append(not old_keys[k])
            if old_keys[k]:
                old_keys[k] -= 1
        for sev in SEV:
            for kind in ("kept", "new"):
                pop = [k for k, f in enumerate(new) if f["sev"] == sev and is_new[k] == (kind == "new")]
                if kind == "kept":
                    lab = [mine[i]["label"] for i, k in m.items() if k is not None and new[k]["sev"] == sev and not is_new[k]]
                else:
                    lab = [x["label"] for x in new_labels if x["repo"] == r["name"] and x["severity"] == sev]
                if pop:
                    strata.append((r["name"], sev, len(pop), sum(x == "TP" for x in lab), len(lab)))

    def est(rows):
        rows = [x for x in rows if x[2]]
        N = sum(x[2] for x in rows)
        if not N:
            return None
        p = var = 0.0
        unlabelled = 0
        for _, _, n_pop, tp, n in rows:
            if not n:
                unlabelled += n_pop
                continue
            w, ph = n_pop / N, tp / n
            pt = (tp + 2) / (n + 4)     # Agresti-Coull p~ for the variance, as precision.py
            p += w * ph
            var += w * w * pt * (1 - pt) / n * max(0.0, 1 - n / n_pop)
        labelled_w = sum(x[2] for x in rows if x[4]) / N
        p = p / labelled_w if labelled_w else 0
        h = 1.96 * var ** 0.5 / (labelled_w or 1)
        return {"precision": round(p, 4), "ci95": [round(max(0, p - h), 4), round(min(1, p + h), 4)], "population": N,
                "unlabelled_population": unlabelled}
    out = {"overall": est(strata), "by_severity": {s: est([x for x in strata if x[1] == s]) for s in SEV},
           "by_repo": {r["name"]: est([x for x in strata if x[0] == r["name"]]) for r in sealed()},
           "new_sample": {"n": len(new_labels), "tp": sum(x["label"] == "TP" for x in new_labels),
                          "wilson": wilson(sum(x["label"] == "TP" for x in new_labels), len(new_labels))}}
    (B / "posthoc_precision.json").write_text(json.dumps(out, indent=1) + "\n")
    if labels_file("labels_posthoc").name.endswith("_private.csv"):    # public: no new-finding TP is a weakness to withhold
        with open(B / "labels_posthoc.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(new_labels[0]))
            w.writeheader()
            w.writerows(new_labels)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    {"scan": scan, "diff": diff, "estimate": estimate}[sys.argv[1]]()
