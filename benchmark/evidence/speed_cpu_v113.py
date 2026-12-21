"""Wall and CPU (user+sys of the scan process) time of a full static scan, 1.1.2 then 1.1.3 alternating, 3 each, median.
CPU time is what the scan itself costs; wall time also counts whatever else the machine was doing.

usage: python3 benchmark/evidence/speed_cpu_v113.py OLD_SCANNER NEW_SCANNER CLONE..."""
import os, statistics, subprocess, sys, time

old, new, *repos = sys.argv[1:]


def once(scanner, repo):
    t0 = time.perf_counter()
    p = subprocess.Popen([sys.executable, scanner, "scan", repo, "--format", "json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _, _, ru = os.wait4(p.pid, 0)
    return time.perf_counter() - t0, ru.ru_utime + ru.ru_stime


for repo in repos:
    r = {old: [], new: []}
    for i in range(3):
        for s in (old, new):
            r[s].append(once(s, repo))
            print(f"  {repo.rsplit('/', 1)[-1]} run {i + 1} {'1.1.2' if s == old else '1.1.3'}: wall {r[s][-1][0]:.1f} s, cpu {r[s][-1][1]:.1f} s", flush=True)
    med = {s: [statistics.median(x[k] for x in r[s]) for k in (0, 1)] for s in r}
    (aw, ac), (bw, bc) = med[old], med[new]
    print(f"{repo.rstrip('/').rsplit('/', 1)[-1]}: wall 1.1.2 {aw:.1f} s, 1.1.3 {bw:.1f} s ({(bw / aw - 1) * 100:+.1f}%); "
          f"cpu 1.1.2 {ac:.1f} s, 1.1.3 {bc:.1f} s ({(bc / ac - 1) * 100:+.1f}%)", flush=True)
