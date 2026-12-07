"""Real, already-fixed vulnerabilities: does breakpoint flag the vulnerable code in the commit before the fix?

usage: python3 benchmark/historical.py select  ->  historical.json
       python3 benchmark/historical.py run     ->  historical_results.json

historical.json holds two pre-registered sets, both fixed before any scan:
  random20  20 advisories drawn with seed 42: the in-scope / out-of-scope mix of real vulnerabilities.
  census    every in-scope advisory in the pool (the random draw left only 3 in scope, too few for recall).

Pool: every published GitHub security advisory of the repos in historical_pool.json that names a fix commit.
Scope: an advisory is in scope if one of its CWEs maps to a breakpoint rule (CWE_RULES); otherwise out of scope.
CAUGHT: scanning the fix commit's parent gives a finding of a mapped rule, in a file the fix changed, within
5 lines of a line the fix removed (or of the point where it inserted code). Anything else in scope is MISSED.
"""
import hashlib
import json
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

B = Path(__file__).resolve().parent
SCANNER = B.parent / "breakpoint_scan.py"
WORK = B / "work" / "historical"
N, WINDOW = 20, 5

XSS = ["JS-XSS-SINK", "JS-XSS-REACT"]
CMD = ["PY-CMD-INJECTION", "PY-SHELL-TRUE", "JS-CMD-INJECTION", "GO-SHELL"]
CWE_RULES = {
    **dict.fromkeys(["CWE-89", "CWE-564"], ["PY-SQLI", "JS-SQLI", "GO-SQLI"]),
    **dict.fromkeys(["CWE-79", "CWE-80", "CWE-83", "CWE-87"], XSS),
    **dict.fromkeys(["CWE-77", "CWE-78", "CWE-88"], CMD),
    **dict.fromkeys(["CWE-94", "CWE-95"], ["PY-EVAL", "JS-EVAL", "JS-NEW-FUNCTION"] + CMD),
    "CWE-502": ["PY-UNSAFE-DESERIALIZE", "PY-YAML-LOAD"],
    **dict.fromkeys(["CWE-798", "CWE-259", "CWE-321"], ["SECRET", "JS-PUBLIC-SECRET", "COMPOSE-LITERAL-PASSWORD", "DOCKER-SECRET-IN-IMAGE"]),
    **dict.fromkeys(["CWE-306", "CWE-862"], ["API-NO-AUTH"]),
    "CWE-295": ["PY-TLS-OFF", "JS-TLS-OFF", "GO-TLS-OFF"],
    **dict.fromkeys(["CWE-942", "CWE-346"], ["CFG-CORS-WILDCARD", "JS-CORS-STAR"]),
    **dict.fromkeys(["CWE-327", "CWE-328", "CWE-916"], ["PY-WEAK-HASH"]),
    **dict.fromkeys(["CWE-338", "CWE-330"], ["JS-WEAK-RANDOM"]),
    **dict.fromkeys(["CWE-489", "CWE-215"], ["PY-DEBUG-ON", "CFG-DEBUG-TRUE"]),
    **dict.fromkeys(["CWE-1104", "CWE-937", "CWE-1035"], ["DEP-VULN"]),
    "CWE-922": ["JS-TOKEN-STORAGE"],
}
KEYWORDS = [  # only when an advisory lists no CWE
    (r"sql injection", "CWE-89"), (r"cross[- ]site scripting|\bxss\b", "CWE-79"), (r"command injection", "CWE-78"),
    (r"path traversal|directory traversal", "CWE-22"), (r"\bssrf\b|server[- ]side request forgery", "CWE-918"),
    (r"\bidor\b|insecure direct object", "CWE-639"), (r"missing authentication|unauthenticated", "CWE-306"),
    (r"hard[- ]?coded", "CWE-798"), (r"open redirect", "CWE-601"), (r"\bcsrf\b|cross[- ]site request forgery", "CWE-352"),
    (r"prototype pollution", "CWE-1321"), (r"denial of service|\bdos\b|redos", "CWE-400"),
]


def cwes(adv):
    if adv["cwes"]:
        return adv["cwes"]
    return [c for rx, c in KEYWORDS if re.search(rx, adv["summary"] or "", re.I)]


def select():
    pool = json.loads((B / "historical_pool.json").read_text())
    for a in pool:
        a["cwes_used"] = cwes(a)
        a["rules"] = sorted({r for c in a["cwes_used"] for r in CWE_RULES.get(c, [])})
        a["scope"] = "in" if a["rules"] else "out"
    picked = random.Random(42).sample(pool, N)
    census = [a for a in pool if a["scope"] == "in"]
    (B / "historical.json").write_text(json.dumps({"random20": picked, "census": census}, indent=1) + "\n")
    print(f"random20: {sum(a['scope'] == 'in' for a in picked)} in scope of {N}; census: {len(census)} of {len(pool)}")


def gh(path):
    return json.loads(subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout)


def changed_lines(files):
    """file -> parent-side line numbers the fix removed, or where it inserted code."""
    out = {}
    for f in files:
        if f.get("status") == "added" or "patch" not in f:
            continue
        lines, old = set(), 0
        for row in f["patch"].split("\n"):
            m = re.match(r"@@ -(\d+)", row)
            if m:
                old = int(m.group(1))
            elif row.startswith("-"):
                lines.add(old)
                old += 1
            elif row.startswith("+"):
                lines.add(max(old - 1, 1))
            else:
                old += 1
        out[f.get("previous_filename", f["filename"])] = lines
    return out


def scan_parent(a, sha, scanner=SCANNER, rules=None):
    """Scan the parent of one fix commit; return the evidence for that commit."""
    commit = gh(f"repos/{a['repo']}/commits/{sha}")
    parent = commit["parents"][0]["sha"]
    d = WORK / a["repo"].replace("/", "__")
    if not (d / ".git").exists():
        d.mkdir(parents=True)
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        subprocess.run(["git", "remote", "add", "origin", f"https://github.com/{a['repo']}"], cwd=d, check=True)
    subprocess.run(["git", "fetch", "-q", "--depth", "1", "origin", parent], cwd=d, check=True, capture_output=True)
    subprocess.run(["git", "checkout", "-q", "-f", "FETCH_HEAD"], cwd=d, check=True, capture_output=True)
    with tempfile.NamedTemporaryFile(suffix=".json") as t:
        p = subprocess.run([sys.executable, str(scanner), "scan", str(d), "--format", "json", "-o", t.name], capture_output=True, text=True)
        assert p.returncode in (0, 1), p.stderr
        findings = json.loads(Path(t.name).read_text())["findings"]
    changed = changed_lines(commit["files"])
    mapped = [f for f in findings if f["rule"] in (rules or a["rules"]) and f["file"] in changed]
    hits = [f for f in mapped if any(abs(f["line"] - n) <= WINDOW for n in changed[f["file"]])]
    return {"fix": commit["sha"], "parent": parent, "files_changed": len(commit["files"]),
            "hits": [[f["rule"], f["file"], f["line"]] for f in hits],
            "mapped_rule_in_changed_files": [[f["rule"], f["file"], f["line"]] for f in mapped]}


def run(scanner=None, tag=None):
    """No args: the pre-registered run of the frozen build. SCANNER TAG: a later build, post-hoc, with
    JS-XSS-TEMPLATE (added in 1.0.4) mapped wherever the XSS rules are."""
    if scanner is None:
        frozen = json.loads((B / "env.json").read_text())["scanner_sha256"]
        assert hashlib.sha256(SCANNER.read_bytes()).hexdigest() == frozen, "scanner is not the frozen build"
    scanner = Path(scanner).resolve() if scanner else SCANNER
    sets = json.loads((B / "historical.json").read_text())
    out = B / ("historical_results.json" if tag is None else f"historical_results.{tag}.json")
    done = {r["ghsa"]: r for r in json.loads(out.read_text())["census"]} if out.exists() else {}
    for a in sets["census"]:
        if a["ghsa"] in done:
            continue
        rules = a["rules"] + (["JS-XSS-TEMPLATE"] if tag and set(XSS) & set(a["rules"]) else [])
        commits = [scan_parent(a, sha, scanner, rules) for sha in a["commits"]]
        r = {"repo": a["repo"], "ghsa": a["ghsa"], "summary": a["summary"], "cwes": a["cwes_used"], "rules": a["rules"],
             "verdict": "caught" if any(c["hits"] for c in commits) else "missed",
             "lenient": "caught" if any(c["mapped_rule_in_changed_files"] for c in commits) else "missed", "commits": commits}
        done[a["ghsa"]] = r
        print(f"{r['verdict']:7} {r['lenient']:7} {a['repo']:26} {a['ghsa']} {[h for c in commits for h in c['hits']]}")
        r20 = [{"repo": x["repo"], "ghsa": x["ghsa"], "verdict": done[x["ghsa"]]["verdict"] if x["scope"] == "in" and x["ghsa"] in done else
                ("out-of-scope" if x["scope"] == "out" else "pending")} for x in sets["random20"]]
        out.write_text(json.dumps({"random20": r20, "census": list(done.values())}, indent=1) + "\n")


def check():
    patch = "@@ -10,4 +10,4 @@\n ctx\n-bad = 1\n+good = 1\n ctx\n@@ -40,2 +40,3 @@\n x\n+inserted\n y"
    assert changed_lines([{"filename": "a.py", "patch": patch}]) == {"a.py": {11, 40}}
    print("ok")


if __name__ == "__main__":
    {"select": select, "run": run, "check": check}[sys.argv[1]](*sys.argv[2:])
