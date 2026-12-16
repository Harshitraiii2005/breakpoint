"""1.1.0, Phase 2: precision of the rules 1.1.0 adds or widens, on the 12 main benchmark repos and the 8 holdout-3 repos.

usage: python3 benchmark/newrules110.py scan V108_SCANNER [DEV|ALL]   ->  work/newrules110/*.json  (1.0.8 and the current file)
       python3 benchmark/newrules110.py sample                        ->  work/newrules110/sample.json, up to 30 per rule
       python3 benchmark/newrules110.py estimate                      ->  newrules110_precision.json, from newrules110_labels.csv

Population: non-INFO findings of RULES that 1.0.8 does not report at the same (rule, file, line). Sampled with seed 42 from the
population sorted by (repo, file, line). Labels follow PROTOCOL.md, "Precision". Post-hoc: these repos were scanned before.
"""
import csv
import json
import random
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

from precision import wilson

B = Path(__file__).resolve().parent
OUT, REPOS = B / "work" / "newrules110", B / "work" / "pinned"
NEW = ["GO-CMD-WRAPPER", "PY-CMD-WRAPPER", "JS-CMD-WRAPPER", "JS-IFRAME-SANDBOX", "JS-EMBED-URL", "JS-MARKDOWN-RAW",
       "GO-SQL-DYNAMIC", "JS-REMOTE-EXEC", "API-AUTH-INCONSISTENT", "WS-NO-AUTH"]
WIDENED = ["JS-XSS-TEMPLATE", "ML-LLM-OUTPUT-EXEC", "ML-LLM-DANGEROUS-FLAG"]
RULES, PER_RULE = NEW + WIDENED, 30


def repos(which="ALL"):
    rs = [(r["name"], r["sha"], r["set"]) for f in ("repos.json", "holdout3_repos.json") for r in json.loads((B / f).read_text())["repos"]]
    return [(n, s) for n, s, kind in rs if which == "ALL" or kind == which]


def scan(v108, which="ALL"):
    OUT.mkdir(parents=True, exist_ok=True)
    for name, sha in repos(which):
        d = REPOS / name.replace("/", "__")
        if not (d / ".git").exists():
            d.mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=d, check=True)
            subprocess.run(["git", "fetch", "-q", "--depth", "1", f"https://github.com/{name}", sha], cwd=d, check=True)
            subprocess.run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=d, check=True, capture_output=True)
        for tag, scanner in (("v108", v108), ("v110", B.parent / "breakpoint_scan.py")):
            o = OUT / f"{name.replace('/', '__')}.{tag}.json"
            if tag == "v108" and o.exists():
                continue
            r = subprocess.run([sys.executable, str(scanner), "scan", str(d), "--format", "json", "-o", str(o)], capture_output=True, text=True)
            assert r.returncode in (0, 1), r.stderr
        print(name, dict(Counter(f["rule"] for f in population([name]))), flush=True)


def population(names=None):
    out = []
    for name in names or [n for n, _ in repos()]:
        stem = OUT / name.replace("/", "__")
        old, new = (json.loads(Path(f"{stem}.{t}.json").read_text())["findings"] for t in ("v108", "v110"))
        had = {(f["rule"], f["file"], f["line"]) for f in old}
        out += [{"repo": name, **f} for f in new if f["rule"] in RULES and f["sev"] != "INFO" and (f["rule"], f["file"], f["line"]) not in had]
    return sorted(out, key=lambda f: (f["rule"], f["repo"], f["file"], f["line"]))


def sample():
    by = defaultdict(list)
    for f in population():
        by[f["rule"]].append(f)
    rows = [f for r in sorted(by) for f in (by[r] if len(by[r]) <= PER_RULE else random.Random(42).sample(by[r], PER_RULE))]
    (OUT / "sample.json").write_text(json.dumps(rows, indent=1) + "\n")
    print({r: (len(v), min(len(v), PER_RULE)) for r, v in sorted(by.items())})


def estimate():
    """first: the required sample, drawn at commit 79d49f1, before any false positive was fixed. final: the frozen rules on the
    same 20 repos. training: the frozen rules on seven checkouts of the 51 advisories' own repos, so not evidence about new code."""
    rows, out = list(csv.DictReader((B / "newrules110_labels.csv").open())), {}
    final = Counter(f["rule"] for f in population())
    for rule in RULES:
        out[rule] = {"new": rule in NEW, "final_findings_on_20_repos": final[rule]}
        for kind in ("first", "training"):
            ls = [r["label"] for r in rows if r["rule"] == rule and r["sample"] == kind]
            tp = ls.count("TP")
            out[rule][kind] = {"n": len(ls), "tp": tp, "unclear": ls.count("UNCLEAR"), "ci95": wilson(tp, len(ls))}
        print(f"{rule:24} first {out[rule]['first']['tp']}/{out[rule]['first']['n']}  final findings {final[rule]}  "
              f"training {out[rule]['training']['tp']}/{out[rule]['training']['n']}")
    (B / "newrules110_precision.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    {"scan": scan, "sample": sample, "estimate": estimate}[sys.argv[1]](*sys.argv[2:])
