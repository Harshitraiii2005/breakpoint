"""Phase 4: speed and memory. Run on an otherwise idle machine.

usage: python3 benchmark/perf.py modes    Acme Shop: static, --deps, --url (local stub server), 5 runs each
       python3 benchmark/perf.py profile  cProfile, serial (-j 1): static on the largest SEALED repo, --deps on Acme
       python3 benchmark/perf.py scale    static, 5 runs each, on repos from 19 to ~12,000 files
       python3 benchmark/perf.py cache    --deps with the OSV disk cache: cold, then warm; findings must not change
Each run appends rows to perf.csv; summaries go to perf.json.
Peak memory is the summed RSS of the scanner's whole process group (it forks one worker per core), sampled every 50 ms.
"""
import cProfile
import csv
import hashlib
import json
import os
import pstats
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

B = Path(__file__).resolve().parent
CURRENT = B.parent / "breakpoint_scan.py"
FROZEN = B / "work" / "breakpoint_scan.frozen.py"
RUNS = 5


def frozen():
    if not FROZEN.exists():
        FROZEN.write_bytes(subprocess.run(["git", "show", "bench-freeze:breakpoint_scan.py"], cwd=B, check=True, capture_output=True).stdout)
    assert hashlib.sha256(FROZEN.read_bytes()).hexdigest() == json.loads((B / "env.json").read_text())["scanner_sha256"]
    return FROZEN


def files(d):
    return len(subprocess.run(["git", "ls-files"], cwd=d, capture_output=True, text=True).stdout.splitlines())


def measure(scanner, target, *flags, env=None):
    """(seconds, peak MiB over the process group, findings)."""
    with tempfile.NamedTemporaryFile(suffix=".json") as t:
        cmd = [sys.executable, str(scanner), "scan", str(target), "--format", "json", "-o", t.name, *flags]
        start = time.perf_counter()
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                             env={**os.environ, **(env or {})})
        peak = 0
        while p.poll() is None:
            rows = subprocess.run(["ps", "-A", "-o", "pgid=,rss="], capture_output=True, text=True).stdout.split("\n")
            peak = max(peak, sum(int(r.split()[1]) for r in rows if r.split()[:1] == [str(p.pid)]))
            time.sleep(0.05)
        secs = time.perf_counter() - start
        assert p.returncode in (0, 1), (cmd, p.returncode)
        return secs, peak / 1024, json.loads(Path(t.name).read_text())["findings"]


def series(name, scanner, target, *flags, env=None, runs=RUNS):
    rows = []
    for i in range(runs):
        secs, mib, found = measure(scanner, target, *flags, env=env(i) if callable(env) else env)
        rows.append({"series": name, "target": target.name, "files": files(target), "scanner": scanner.name, "run": i + 1,
                     "seconds": round(secs, 3), "peak_mib": round(mib, 1), "findings": len(found)})
    new = not (B / "perf.csv").exists()
    with open(B / "perf.csv", "a", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        if new:
            w.writeheader()
        w.writerows(rows)
    s = sorted(r["seconds"] for r in rows)
    summary = {"files": rows[0]["files"], "runs": runs, "median_s": round(statistics.median(s), 2),
               "p95_s": round(s[min(len(s) - 1, round(0.95 * (len(s) - 1)))], 2),
               "peak_mib": max(r["peak_mib"] for r in rows), "findings": sorted({r["findings"] for r in rows})}
    print(name, summary)
    return summary


def save(section, data):
    p = B / "perf.json"
    d = json.loads(p.read_text()) if p.exists() else {}
    d[section] = data
    p.write_text(json.dumps(d, indent=1) + "\n")


ACME = B / "work" / "acme"


def modes():
    stub = tempfile.mkdtemp()
    srv = subprocess.Popen([sys.executable, "-m", "http.server", "18765", "--bind", "127.0.0.1", "-d", stub],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    try:
        f = frozen()
        save("modes", {"static": series("acme-static", f, ACME),
                       "deps": series("acme-deps", f, ACME, "--deps"),
                       "url": series("acme-url-stub", f, ACME, "--url", "http://127.0.0.1:18765")})
    finally:
        srv.terminate()


def top(prof, total_label):
    st = pstats.Stats(prof)
    total = st.total_tt
    rows = sorted(st.stats.items(), key=lambda kv: -kv[1][2])[:5]   # by self time
    net = sum(v[3] for k, v in st.stats.items() if k[2] == "http")  # cumulative time inside http()
    return {"total_s": round(total, 2), "network_share": round(net / total, 3) if total else 0,
            "top5_self_time": [[f"{Path(k[0]).name}:{k[1]} {k[2]}", round(v[2], 2), round(v[2] / total, 3)] for k, v in rows],
            "what": total_label}


def profile():
    out = {}
    for label, target, flags in (("static, hoppscotch (2,525 files)", B / "work" / "hoppscotch__hoppscotch", []),
                                 ("--deps, Acme Shop", ACME, ["--deps"])):
        with tempfile.NamedTemporaryFile(suffix=".prof") as prof, tempfile.NamedTemporaryFile(suffix=".json") as o:
            subprocess.run([sys.executable, "-m", "cProfile", "-o", prof.name, str(frozen()), "scan", str(target), "-j", "1",
                            "--format", "json", "-o", o.name, *flags], capture_output=True, check=False)
            out[label] = top(prof.name, label)
            print(label, out[label])
    save("profile", out)


SCALE = [("acme", ACME), ("full-stack-fastapi-template", B / "work" / "fastapi__full-stack-fastapi-template"),
         ("NextChat", B / "work" / "ChatGPTNextWeb__NextChat"), ("umami", B / "work" / "umami-software__umami"),
         ("hoppscotch", B / "work" / "hoppscotch__hoppscotch"), ("langflow", B / "work" / "scale" / "langflow")]


def scale():
    f, out = frozen(), {}
    for name, d in SCALE:
        out[name] = series(f"scale-{name}", f, d)
    out["langflow -j 1"] = series("scale-langflow-j1", f, SCALE[-1][1], "-j", "1", runs=1)
    save("scale", out)


def cache():
    """Same Acme --deps scan: the frozen build (no cache), then the cached build cold and warm."""
    tmp = tempfile.mkdtemp()
    out = {"frozen": series("cache-frozen", frozen(), ACME, "--deps"),
           "cold": series("cache-cold", CURRENT, ACME, "--deps", env=lambda i: {"XDG_CACHE_HOME": tempfile.mkdtemp()}),
           "warm": (measure(CURRENT, ACME, "--deps", env={"XDG_CACHE_HOME": tmp}),   # priming run, not recorded
                    series("cache-warm", CURRENT, ACME, "--deps", env={"XDG_CACHE_HOME": tmp}))[1]}
    found = {k: measure(s, ACME, "--deps", env=e)[2]
             for k, s, e in (("frozen", frozen(), None), ("cold", CURRENT, {"XDG_CACHE_HOME": tempfile.mkdtemp()}),
                             ("warm", CURRENT, {"XDG_CACHE_HOME": tmp}))}
    full = {k: Counter((f["rule"], f["file"], f["line"], f["msg"]) for f in v) for k, v in found.items()}
    vulns = {k: Counter((f["file"], f["msg"]) for f in v if f["rule"] == "DEP-VULN") for k, v in found.items()}
    out["cold_equals_warm"] = full["cold"] == full["warm"]                  # the cache never changes a finding
    out["dep_vulns_equal_frozen"] = vulns["frozen"] == vulns["warm"]        # same advisories; 1.0.4 fixed their lines
    print("cold == warm:", out["cold_equals_warm"], " DEP-VULN same as frozen:", out["dep_vulns_equal_frozen"])
    save("cache", out)


if __name__ == "__main__":
    {"modes": modes, "profile": profile, "scale": scale, "cache": cache}[sys.argv[1]]()
