"""Wall time of a full static scan, final 1.1.2 against 1.1.3, on full clones of django and vscode. Runs alternate,
3 each, and the median counts. Run alone: nothing else on the machine.

usage: python3 benchmark/evidence/speed_v113.py OLD_SCANNER NEW_SCANNER CLONE... > benchmark/evidence/v113_speed.txt"""
import statistics, subprocess, sys, time

old, new, *repos = sys.argv[1:]
for repo in repos:
    t = {old: [], new: []}
    for _ in range(3):
        for s in (old, new):
            t0 = time.perf_counter()
            subprocess.run([sys.executable, s, "scan", repo, "--format", "json"], capture_output=True)
            t[s].append(time.perf_counter() - t0)
    a, b = statistics.median(t[old]), statistics.median(t[new])
    print(f"{repo.rstrip('/').rsplit('/', 1)[-1]}: 1.1.2 {a:.1f} s, 1.1.3 {b:.1f} s ({(b / a - 1) * 100:+.1f}%); runs {[round(x, 1) for x in t[old]]} / {[round(x, 1) for x in t[new]]}")
