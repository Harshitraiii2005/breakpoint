"""Holdout: 1.0.3 (bench-freeze) vs 1.0.4 (holdout-freeze) on the 4 DEV repos, measured once (PROTOCOL.md).
Holdout 2: the same procedure for 1.0.4 vs 1.0.5 (holdout2-freeze) on holdout2_repos.json: add "2" after the command.
Holdout 3: 1.0.6 (v1.0.6) vs 1.0.7 (holdout3-freeze) on holdout3_repos.json's web strand: add "3". Then
       python3 benchmark/holdout.py newrules 3   labels_holdout3_newrules_private.csv: up to 10 findings per rule new in
                                              1.0.7, from 1.0.7's scans of both strands (infra repos are scanned here)
Holdout 4: 1.1.0 (5ab30e8) vs 1.1.1 (its freeze commit) on holdout4_repos.json: add "4". The sample also holds what the
       fixes removed (up to 40) and added (up to 20), mixed in so that a row doesn't say which group it is from.
Holdout 5: 1.1.1 vs 1.1.2 (its freeze commit) on holdout5_repos.json: add "5". Sampled by pool, not by repo: up to 60
       blocking findings and up to 60 others of the three rule groups 1.1.2 works on.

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
import re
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
V105 = ("holdout2-freeze", "holdout2_scanner_sha256")    # sha256 recorded in env.json at the freeze
V106 = ("v1.0.6", "715c41b19c2525c5909fbbfa6b258be5af9cf6e9d4ba80c9260608327f917238")
V107 = ("holdout3-freeze", "holdout3_scanner_sha256")
V110 = ("5ab30e8", "historical2_scanner_sha256")
V111 = ("fd50abc", "holdout4_scanner_sha256")
V112 = ("holdout5-freeze", "holdout5_scanner_sha256")
SET = sys.argv[2] if len(sys.argv) > 2 else ""      # "" = holdout 1, "2" = holdout 2, "3" = holdout 3
VERSIONS = {"": {"v103": V103, "v104": V104}, "2": {"v104": V104, "v105": V105}, "3": {"v106": V106, "v107": V107},
            "4": {"v110": V110, "v111": V111}, "5": {"v111": V111, "v112": V112}}[SET]
BUDGET, CRIT_CAP = 15 if SET == "4" else 25, 8
NAME = f"holdout{SET}"
LABELS, KEY = B / f"labels_{NAME}_private.csv", B / f"{NAME}_key_private.json"


def dev(strand="HOLDOUT3"):
    if SET:
        return [r for r in json.loads((B / f"holdout{SET}_repos.json").read_text())["repos"] if r["set"] in ("HOLDOUT2", "HOLDOUT4", "HOLDOUT5", strand)]
    return [r for r in json.loads((B / "repos.json").read_text())["repos"] if r["set"] == "DEV"]


def slug(name):
    return name.replace("/", "__")


def scanner(v):
    """The tagged build, extracted from git and checked against its recorded sha256."""
    tag, sha = VERSIONS[v]
    if len(sha) != 64:      # a key in env.json, written at the freeze
        sha = json.loads((B / "env.json").read_text())[sha]
    p = B / "work" / f"breakpoint_scan.{v}.py"
    if not p.exists():
        p.write_bytes(subprocess.run(["git", "show", f"{tag}:breakpoint_scan.py"], cwd=B, check=True, capture_output=True).stdout)
    assert hashlib.sha256(p.read_bytes()).hexdigest() == sha, f"{p} is not {tag}"
    return p


def raw(name, v):
    return B / "raw" / f"{slug(name)}.{NAME}.{v}.deps.json"


def findings(name, v):
    return [f for f in json.loads(raw(name, v).read_text())["findings"] if f["sev"] != "INFO"]


def scan(repos=None, versions=None):
    from run_scans import checkout
    for r in repos or dev():
        d = checkout(r)     # clones at the pinned sha if missing; exits if a checkout is elsewhere
        for v in versions or VERSIONS:
            out = raw(r["name"], v)
            if out.exists():
                continue
            p = subprocess.run([sys.executable, str(scanner(v)), "scan", str(d), "--deps", "--format", "json", "-o", str(out)],
                               capture_output=True, text=True)
            assert p.returncode in (0, 1), p.stderr[-1500:]
            with open(B / "raw" / "SHA256SUMS", "a") as sums:
                sums.write(f"{hashlib.sha256(out.read_bytes()).hexdigest()}  {out.name}\n")
            print(f"{r['name']:38} {v} {len(json.loads(out.read_text())['findings'])}")


def changed():
    """Holdout 4: (what only 1.1.0 reports, what only 1.1.1 reports), sorted."""
    at = [{(r["name"], f["rule"], f["file"], f["line"]): f for r in dev() for f in findings(r["name"], v)} for v in VERSIONS]
    return [sorted((k, a[k]) for k in a.keys() - b.keys()) for a, b in (at, at[::-1])]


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
    if SET == "4":
        for group, n, pop in zip(("removed", "added"), (40, 20), changed()):
            for k, f in random.Random(42).sample(pop, min(n, len(pop))):
                pooled.setdefault(k, {"repo": k[0], "rule": f["rule"], "severity": f["sev"], "file": f["file"],
                                      "line": f["line"], "message": f["msg"], "label": "", "reason": ""})
                key[k].append(group)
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
    if SET == "4":
        for group, pop in zip(("removed", "added"), changed()):
            mine = [x for x in labels if group in key[x["id"]]]
            out[group] = {"findings": len(pop), **sample_stat(mine), "tp": [[x["repo"], x["rule"]] for x in mine if x["label"] == "TP"]}
            print(group, out[group])
    (B / f"{NAME}_precision.json").write_text(json.dumps(out, indent=1) + "\n")
    with open(B / f"{NAME}_labels.csv", "w", newline="") as fh:     # public copy: withheld rows lose file, line and reason
        w = csv.DictWriter(fh, [*labels[0], "versions"])
        w.writeheader()
        w.writerows({**x, "versions": " ".join(key[x["id"]]),
                     **({"file": "[withheld until disclosed]", "line": "", "reason": "[withheld until disclosed]"} if x.get("withhold") else {})} for x in labels)
    for v in VERSIONS:
        print(v, out[v]["strict"]["overall"], out[v]["sample"]["strict"])


GROUPS = {"JS-XSS-SINK": "JS-XSS-SINK", "JS-SQLI": "SQL", "GO-SQLI": "SQL", "PY-SQLI": "SQL", "API-NO-AUTH": "API-NO-AUTH"}
BLOCKING = ("CRITICAL", "HIGH")


def pools():
    """Holdout 5: {"A": {key: severity per version}, "B": ...}. A: HIGH or CRITICAL in either version, outside DEP-VULN; B: the
    rest of the three groups, any severity above INFO. Plus the finding itself, for the label sheet."""
    sev, info = defaultdict(dict), {}
    for r in dev():
        for v in VERSIONS:
            for f in findings(r["name"], v):
                k = (r["name"], f["rule"], f["file"], f["line"])
                if f["rule"] != "DEP-VULN" and (f["rule"] in GROUPS or f["sev"] in BLOCKING):
                    sev[k][v] = min(sev[k].get(v, f["sev"]), f["sev"], key=SEVS.index)
                    info[k] = f
    for r in dev():         # a finding that blocks in one version keeps its severity in the other
        for v in VERSIONS:
            for f in findings(r["name"], v):
                k = (r["name"], f["rule"], f["file"], f["line"])
                if k in sev:
                    sev[k].setdefault(v, f["sev"])
    out = {"A": {}, "B": {}}
    for k in sorted(sev):
        out["A" if set(sev[k].values()) & set(BLOCKING) else "B"][k] = sev[k]
    return out, info


def sample5():
    assert not LABELS.exists(), "the holdout sample is drawn once"
    both, info = pools()
    keys = [k for pop in both.values() for k in random.Random(42).sample(list(pop), min(60, len(pop)))]
    random.Random(42).shuffle(keys)
    with open(LABELS, "w", newline="") as fh:       # no version, no pool and no severity: they would tell the versions apart
        w = csv.DictWriter(fh, ["id", "repo", "rule", "file", "line", "label", "reason", "withhold"])
        w.writeheader()
        w.writerows({"id": i, "repo": k[0], "rule": k[1], "file": k[2], "line": k[3]} for i, k in enumerate(keys))
    print(len(keys), "rows to label; population", {p: len(x) for p, x in both.items()})


def estimate5():
    labels = list(csv.DictReader(open(LABELS)))
    assert all(x["label"] in ("TP", "FP", "UNCLEAR") for x in labels), "label every row first"
    lab = {(x["repo"], x["rule"], x["file"], int(x["line"])): x for x in labels}
    both, _ = pools()

    def stat(v, want):
        """Precision of the findings version v reports and want(key, severity) keeps, weighted by pool."""
        strata = []
        for pop in both.values():
            mine = [k for k in pop if v in pop[k] and want(k, pop[k][v])]
            strata.append((len(mine), [lab[k] for k in mine if k in lab]))
        rows = [x for _, r in strata for x in r]
        return {"findings": sum(n for n, _ in strata), **{m: stratified(strata, m == "lenient") for m in ("strict", "lenient")}, "sample": sample_stat(rows)}
    out = {}
    for v in VERSIONS:
        out[v] = {"blocking": stat(v, lambda k, s: s in BLOCKING),
                  **{g: {"medium_up": stat(v, lambda k, s, g=g: GROUPS.get(k[1]) == g and s != "LOW"),
                         "all": stat(v, lambda k, s, g=g: GROUPS.get(k[1]) == g)} for g in dict.fromkeys(GROUPS.values())}}
    old, new = VERSIONS
    moved = [(k, p[k].get(old), p[k].get(new)) for p in both.values() for k in p if p[k].get(old) != p[k].get(new)]
    out["changed"] = {"dropped": sum(b is None for _, _, b in moved), "added": sum(a is None for _, a, _ in moved),
                      "labels": [[lab[k]["label"], lab[k]["repo"], k[1], a, b] for k, a, b in moved if k in lab]}
    (B / f"{NAME}_precision.json").write_text(json.dumps(out, indent=1) + "\n")
    where = {k: p for p in both.values() for k in p}
    with open(B / f"{NAME}_labels.csv", "w", newline="") as fh:     # public copy: withheld rows lose file, line and reason
        w = csv.DictWriter(fh, [*labels[0], *VERSIONS])
        w.writeheader()
        w.writerows({**x, **{v: where[k][k].get(v, "") for v in VERSIONS},
                     **({"file": "[withheld until disclosed]", "line": "", "reason": "[withheld until disclosed]"} if x["withhold"] else {})} for k, x in lab.items())
    for v in VERSIONS:
        for name, x in [("blocking", out[v]["blocking"]), *((g, out[v][g]["medium_up"]) for g in dict.fromkeys(GROUPS.values()))]:
            print(v, f"{name:12}", x["findings"], x["strict"], x["sample"]["strict"])
    print({k: n for k, n in out["changed"].items() if k != "labels"})


NEW_LABELS = B / "labels_holdout3_newrules_private.csv"


def rules_of(v):
    src = subprocess.run(["git", "show", f"{VERSIONS[v][0]}:breakpoint_scan.py"], cwd=B, check=True, capture_output=True, text=True).stdout
    return set(re.findall(r'"((?:[A-Z]{2,}[A-Z0-9]*-)+[A-Z0-9]+)"', src))


def newrules():
    """1.0.7 only: every non-INFO finding of a rule 1.0.6 lacks, in both strands; up to 10 per rule (seed 42)."""
    assert SET == "3" and not NEW_LABELS.exists(), "drawn once, for holdout 3"
    infra = dev("HOLDOUT3-INFRA")
    scan(infra, ["v107"])
    new = rules_of("v107") - rules_of("v106")
    pop = defaultdict(list)
    for r in dev() + infra:
        for f in findings(r["name"], "v107"):
            if f["rule"] in new:
                pop[f["rule"]].append({**f, "repo": r["name"]})
    rows = []
    for rule in sorted(pop):
        fs = sorted(pop[rule], key=lambda f: (f["repo"], f["file"], f["line"]))
        rows += random.Random(42).sample(fs, min(10, len(fs)))
    with open(NEW_LABELS, "w", newline="") as fh:
        w = csv.DictWriter(fh, ["id", "repo", "rule", "severity", "file", "line", "message", "label", "reason"])
        w.writeheader()
        w.writerows({"id": i, "repo": f["repo"], "rule": f["rule"], "severity": f["sev"], "file": f["file"], "line": f["line"],
                     "message": f["msg"], "label": "", "reason": ""} for i, f in enumerate(rows))
    print(len(rows), "rows;", {k: len(v) for k, v in sorted(pop.items())})


def newrules_estimate():
    labels = list(csv.DictReader(open(NEW_LABELS)))
    assert all(x["label"] in ("TP", "FP", "UNCLEAR") for x in labels), "label every row first"
    by_rule = defaultdict(list)
    for x in labels:
        by_rule[x["rule"]].append(x)
    out = {"all": sample_stat(labels), "by_rule": {k: sample_stat(v) for k, v in sorted(by_rule.items())}}
    (B / "holdout3_newrules_precision.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out["all"]))


if __name__ == "__main__":
    {"scan": scan, "sample": sample5 if SET == "5" else sample, "estimate": estimate5 if SET == "5" else estimate, "newrules": newrules,
     "newrules_estimate": newrules_estimate}[sys.argv[1]]()
