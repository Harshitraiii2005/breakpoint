"""core/'s missed lines and branches per file, from the scoreboard's own coverage run (tools/scoreboard.py coverage()).

usage: .dev/bin/python benchmark/evidence/core_coverage.py REPO_ROOT"""
import importlib
import json
import os
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root / "tools"))
os.chdir(root)
scoreboard = importlib.import_module("scoreboard")  # found through tools/ on the path above

captured = {}
tool = scoreboard.tool


def keep_report(*args, **kw):
    r = tool(*args, **kw)
    if args[:2] == ("coverage", "json"):
        captured["report"] = json.loads(r.stdout)
    return r


scoreboard.tool = keep_report
rc, ok, total, core = scoreboard.coverage()
print(f"tests ok {ok} rc {rc}; overall {total:.2f}%; core/ {core:.2f}%")
for name, f in sorted(captured["report"]["files"].items()):
    if "/core/" not in name:
        continue
    s = f["summary"]
    print(f"\n{name}: stmts {s['num_statements']} missed {s['missing_lines']}; "
          f"branches {s['num_branches']} missed {s['missing_branches']}")
    print("  missing lines:", f["missing_lines"])
    print("  missing branches:", f["missing_branches"])
