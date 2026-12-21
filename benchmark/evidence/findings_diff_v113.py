"""Full findings of two scanner builds, compared: rule, file, line, severity, message, and the exit code.
Repos: the 28 older regression repos (benchmark/work, minus the holdout-5 set) plus extra folders given after --also,
each scanned as is; a folder ending in :untrusted is scanned with --untrusted.

usage: python3 benchmark/evidence/findings_diff_v113.py OLD_SCANNER NEW_SCANNER WORK_DIR [--also DIR[:untrusted]...]
(WORK_DIR: benchmark/work of the main checkout, where the repos are cloned)"""
import concurrent.futures as cf, json, subprocess, sys
from pathlib import Path

old, new, work, *rest = sys.argv[1:]
work = Path(work)
raw = (work.parent / "holdout5_repos.json").read_text()
repos = [(p, ()) for p in sorted(work.iterdir()) if "__" in p.name and p.name != "__pycache__" and p.name.replace("__", "/", 1) not in raw]
for x in rest[1:] if rest[:1] == ["--also"] else []:
    d, _, mode = x.partition(":")
    repos.append((Path(d), ("--untrusted",) if mode == "untrusted" else ()))


def scan(build, repo, args):
    r = subprocess.run([sys.executable, build, "scan", str(repo), "--json", *args], capture_output=True, text=True, timeout=1800)
    return r.returncode, sorted((f["rule"], f["file"], f["line"], f["sev"], f["msg"]) for f in json.loads(r.stdout)["findings"])


def both(item):
    repo, args = item
    return repo.name + "".join(" " + a for a in args), scan(old, repo, args), scan(new, repo, args)


same = 0
with cf.ThreadPoolExecutor(4) as ex:
    for name, (ea, a), (eb, b) in ex.map(both, repos):
        ok = a == b and ea == eb
        same += ok
        print(f"{name}: {len(a)} vs {len(b)} findings, exit {ea} vs {eb}: {'identical' if ok else 'DIFFERENT'}", flush=True)
        for x in [x for x in a if x not in b]:
            print("   only before:", x)
        for x in [x for x in b if x not in a]:
            print("   only after: ", x)
print(f"{same} of {len(repos)} identical")
