"""use2.js (`app.use(` x 20,000, from benchmark/evidence/hostile_v112.py): final 1.1.2 then 1.1.3, back to back, 3 runs each.
Median wall time; a run over 600 s is stopped and counted as 600+.

usage: python3 benchmark/evidence/use2_v113.py OLD_SCANNER NEW_SCANNER > benchmark/evidence/v113_use2.txt"""
import statistics, subprocess, sys, tempfile, time
from pathlib import Path

src = (Path(__file__).parent / "hostile_v112.py").read_text()
ns = {}
exec(compile(src[src.index("H={"):src.index("only=")], "hostile_v112.py", "exec"), ns)  # noqa: S102  the corpus is a literal dict in our own file
old, new = sys.argv[1:3]
d = tempfile.mkdtemp()
Path(d, "use2.js").write_text(ns["H"]["use2.js"])
t = {old: [], new: []}
for _ in range(3):
    for s in (old, new):
        t0 = time.perf_counter()
        try:
            subprocess.run([sys.executable, s, "scan", d, "--format", "json"], capture_output=True, timeout=600)
            t[s].append(time.perf_counter() - t0)
        except subprocess.TimeoutExpired:
            t[s].append(600.0)
for s, name in ((old, "1.1.2"), (new, "1.1.3")):
    print(f"use2.js {name}: median {statistics.median(t[s]):.2f} s; runs {[round(x, 2) for x in t[s]]}")
