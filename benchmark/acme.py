"""Phase 3: Acme Shop regression. The frozen scanner, with --deps, on the demo at the commit that planted the bugs.

usage: python3 benchmark/acme.py                ->  acme_regression.json  (the frozen build)
       python3 benchmark/acme.py SCANNER TAG    ->  acme_regression.TAG.json
Matching is prove.py's: each planted (rule, file, count) is checked off against findings with the same rule and file.
Acme Shop is not a blind test for 1.0.3: its rules were fixed using this repo.
"""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

B = Path(__file__).resolve().parent
SCANNER = B.parent / "breakpoint_scan.py"
REPO, SHA = "https://github.com/Harshitraiii2005/breakpoint-demo", "79495d2f3444957d13ef1c909d6930315bcc23a0"

if len(sys.argv) > 2:
    SCANNER, OUT = Path(sys.argv[1]).resolve(), B / f"acme_regression.{sys.argv[2]}.json"
else:
    OUT = B / "acme_regression.json"
    frozen = json.loads((B / "env.json").read_text())["scanner_sha256"]
    assert hashlib.sha256(SCANNER.read_bytes()).hexdigest() == frozen, "scanner is not the frozen build"
d = B / "work" / "acme"
if not (d / ".git").exists():
    subprocess.run(["git", "clone", "-q", REPO, str(d)], check=True)
subprocess.run(["git", "checkout", "-q", "-f", SHA], cwd=d, check=True)
with tempfile.NamedTemporaryFile(suffix=".json") as t:
    start = time.time()
    p = subprocess.run([sys.executable, str(SCANNER), "scan", str(d), "--deps", "--format", "json", "-o", t.name], capture_output=True, text=True)
    secs = round(time.time() - start, 1)
    report = json.loads(Path(t.name).read_text())
found = Counter((f["rule"], f["file"]) for f in report["findings"])
planted = json.loads((d / "planted-bugs.json").read_text())
missed = []
for bug in planted:
    got = min(found[(bug["rule"], bug["file"])], bug["count"])
    found[(bug["rule"], bug["file"])] -= got
    if got < bug["count"]:
        missed.append({**bug, "caught": got})
total = sum(b["count"] for b in planted)
out = {"repo": REPO, "sha": SHA, "breakpoint": report["version"], "seconds_with_deps": secs, "exit": p.returncode,
       "planted": total, "caught": total - sum(m["count"] - m["caught"] for m in missed), "missed": missed,
       "not_planted": sorted([r, f] for (r, f), n in found.items() for _ in range(n)),
       "by_severity": Counter(f["sev"] for f in report["findings"])}
OUT.write_text(json.dumps(out, indent=1) + "\n")
print(f"caught {out['caught']}/{total}, not planted {len(out['not_planted'])}, {dict(out['by_severity'])}, {secs}s")
