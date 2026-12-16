"""Real, already-fixed vulnerabilities: does breakpoint flag the vulnerable code in the commit before the fix?

usage: python3 benchmark/historical.py select  ->  historical.json
       python3 benchmark/historical.py run     ->  historical_results.json
       python3 benchmark/historical.py run SCANNER TAG     ->  historical_results.TAG.json   (post-hoc, the same 51)
       python3 benchmark/historical.py run2 SCANNER TAG    ->  historical2_results.TAG.json  (historical set 2, once per version)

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
import time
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


# Rules added after the census was fixed, scored wherever the rule on the left is. No CWE is added, so scope is unchanged.
# The ML-LLM-* rules date from 1.0.7 and count for 1.0.8 too.
LATER_RULES = {
    "JS-XSS-SINK": ["JS-XSS-TEMPLATE", "JS-IFRAME-SANDBOX", "JS-EMBED-URL", "JS-MARKDOWN-RAW"],
    "GO-SHELL": ["GO-CMD-WRAPPER", "PY-CMD-WRAPPER", "JS-CMD-WRAPPER"],
    "PY-EVAL": ["ML-LLM-OUTPUT-EXEC", "ML-LLM-DANGEROUS-FLAG", "JS-REMOTE-EXEC"],
    "GO-SQLI": ["GO-SQL-DYNAMIC"],
    "API-NO-AUTH": ["API-AUTH-INCONSISTENT", "WS-NO-AUTH"],
}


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


def git(d, *args):
    for wait in (5, 30, None):      # a dropped connection is not a miss
        p = subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=d, capture_output=True)
        if not p.returncode:
            return p.stdout.decode("utf-8", "replace")
        if wait is None:
            raise RuntimeError(p.stderr.decode("utf-8", "replace")[-300:])
        time.sleep(wait)


def diff_files(text):
    """`git diff` output in the shape of GitHub's commit API. The API leaves "patch" out for most files of a large
    commit, and those files were silently treated as unchanged (found 2026-12-16; REPORT.md, 1.1.0)."""
    out = []
    for part in re.split(r"(?m)^diff --git ", text)[1:]:
        head, at, hunks = part.partition("\n@@ ")
        old, new = re.search(r"(?m)^--- (?:a/)?(.*?)\t?$", head), re.search(r"(?m)^\+\+\+ (?:b/)?(.*?)\t?$", head)
        if at and old and new:
            out.append({"filename": new.group(1), "previous_filename": old.group(1), "patch": "@@ " + hunks.rstrip("\n"),
                        "status": "added" if old.group(1) == "/dev/null" else "modified"})
    return out


def scan_parent(a, sha, scanner=SCANNER, rules=None):
    """Scan the parent of one fix commit; return the evidence for that commit."""
    commit = gh(f"repos/{a['repo']}/commits/{sha}")
    parent, sha = commit["parents"][0]["sha"], commit["sha"]
    d = WORK / a["repo"].replace("/", "__")
    if not (d / ".git").exists():
        d.mkdir(parents=True)
        git(d, "init", "-q")
        git(d, "remote", "add", "origin", f"https://github.com/{a['repo']}")
    for c in (parent, sha):
        if subprocess.run(["git", "cat-file", "-e", f"{c}^{{tree}}"], cwd=d, capture_output=True).returncode:
            git(d, "fetch", "-q", "--depth", "1", "origin", c)
    git(d, "checkout", "-q", "-f", parent)
    git(d, "clean", "-qfdx")
    with tempfile.NamedTemporaryFile(suffix=".json") as t:
        p = subprocess.run([sys.executable, str(scanner), "scan", str(d), "--format", "json", "-o", t.name], capture_output=True, text=True)
        assert p.returncode in (0, 1), p.stderr
        findings = json.loads(Path(t.name).read_text())["findings"]

    def score(changed):
        mapped = [f for f in findings if f["rule"] in (rules or a["rules"]) and f["file"] in changed]
        hits = [f for f in mapped if any(abs(f["line"] - n) <= WINDOW for n in changed[f["file"]])]
        return [[f["rule"], f["file"], f["line"]] for f in hits], [[f["rule"], f["file"], f["line"]] for f in mapped]
    files = diff_files(git(d, "diff", "-M", parent, sha))
    (hits, mapped), (api_hits, api_mapped) = score(changed_lines(files)), score(changed_lines(commit["files"]))
    return {"fix": sha, "parent": parent, "files_changed": len(commit["files"]), "hits": hits, "mapped_rule_in_changed_files": mapped,
            "api_patches_only": {"missing_patches": sum("patch" not in f for f in commit["files"]), "hits": api_hits, "mapped": bool(api_mapped)}}


def later(rules, tag):
    return rules + [x for r in rules for x in LATER_RULES.get(r, ())] if tag else rules


def result(a, rules, scanner):
    commits = [scan_parent(a, sha, scanner, rules) for sha in a["commits"]]

    def word(got):
        return "caught" if any(got) else "missed"
    return {"verdict": word(c["hits"] for c in commits), "lenient": word(c["mapped_rule_in_changed_files"] for c in commits),
            "verdict_api_patches_only": word(c["api_patches_only"]["hits"] for c in commits),
            "lenient_api_patches_only": word(c["api_patches_only"]["mapped"] for c in commits), "commits": commits}


def run(scanner=None, tag=None):
    """No args: the pre-registered run of the frozen build. SCANNER TAG: a later build, post-hoc, with LATER_RULES."""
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
        r = {"repo": a["repo"], "ghsa": a["ghsa"], "summary": a["summary"], "cwes": a["cwes_used"], "rules": a["rules"],
             **result(a, later(a["rules"], tag), scanner)}
        done[a["ghsa"]] = r
        print(f"{r['verdict']:7} {r['lenient']:7} {a['repo']:26} {a['ghsa']} {[h for c in r['commits'] for h in c['hits']]}", flush=True)
        r20 = [{"repo": x["repo"], "ghsa": x["ghsa"], "verdict": done[x["ghsa"]]["verdict"] if x["scope"] == "in" and x["ghsa"] in done else
                ("out-of-scope" if x["scope"] == "out" else "pending")} for x in sets["random20"]]
        out.write_text(json.dumps({"random20": r20, "census": list(done.values())}, indent=1) + "\n")


def run2(scanner, tag):
    """Set 2. CWEs are read here, by the script, and mapped exactly as for the first set; only counts are printed. An
    interrupted run resumes after the last advisory written: none is scanned twice by the same version."""
    out, cache = B / f"historical2_results.{tag}.json", WORK.parent / "historical2_cwes.json"
    known = json.loads(cache.read_text()) if cache.exists() else {}
    done = json.loads(out.read_text())["advisories"] if out.exists() else []
    for a in json.loads((B / "historical2.json").read_text())["advisories"]:
        if any(r["ghsa"] == a["ghsa"] for r in done):
            continue
        if a["ghsa"] not in known:
            adv = gh(f"repos/{a['repo']}/security-advisories/{a['ghsa']}")
            known[a["ghsa"]] = cwes({"cwes": adv.get("cwe_ids") or [], "summary": adv.get("summary")})
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(known))
        rules = sorted({r for c in known[a["ghsa"]] for r in CWE_RULES.get(c, [])})
        r = {**a, "cwes": known[a["ghsa"]], "rules": rules, "scope": "in" if rules else "out"}
        done.append({**r, **(result(a, later(rules, tag), Path(scanner).resolve()) if rules else {"verdict": "missed", "lenient": "missed"})})
        out.write_text(json.dumps({"scanner_sha256": hashlib.sha256(Path(scanner).read_bytes()).hexdigest(), "advisories": done}, indent=1) + "\n")
        print(f"{len(done)} done", flush=True)
    ins = [r for r in done if r["scope"] == "in"]
    for key in ("verdict", "lenient"):
        print(f"{tag} {key}: {sum(r[key] == 'caught' for r in ins)} of {len(ins)} in scope, of {len(done)} in all")


def check():
    patch = "@@ -10,4 +10,4 @@\n ctx\n-bad = 1\n+good = 1\n ctx\n@@ -40,2 +40,3 @@\n x\n+inserted\n y"
    assert changed_lines([{"filename": "a.py", "patch": patch}]) == {"a.py": {11, 40}}
    text = ("diff --git a/x.py b/y.py\nsimilarity index 90%\n--- a/x.py\n+++ b/y.py\n@@ -3,2 +3,1 @@\n ctx\n--- gone\n"
            "diff --git a/n b/n\nnew file mode 100644\n--- /dev/null\n+++ b/n\n@@ -0,0 +1 @@\n+x\ndiff --git a/i.png b/i.png\nBinary files differ\n")
    assert changed_lines(diff_files(text)) == {"x.py": {4}}
    print("ok")


if __name__ == "__main__":
    {"select": select, "run": run, "run2": run2, "check": check}[sys.argv[1]](*sys.argv[2:])
