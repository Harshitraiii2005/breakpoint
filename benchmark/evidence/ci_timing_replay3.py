"""Re-judge saved CI timing runs (rounds.json from each run's artifact) on their first 3 rounds, with ci_timing.judge."""
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import ci_timing
for label, d in zip(sys.argv[2::2], sys.argv[3::2]):
    runs = json.loads(next(Path(d).rglob("rounds.json")).read_text())
    for n in (5, 3):
        code, lines = ci_timing.judge([r for r in runs if r["round"] <= n], n)
        print(f"== {label}, first {n} rounds")
        print("\n".join(x for x in lines if "median ratio" in x or x.startswith(("VERDICT", "findings"))))
