"""Wall seconds per phase of a normal parallel run (default --jobs), from the scanner's own phase() calls, plus the end of
the worker pool (first post-pool check). Alternates the given scanners, 3 runs each; prints every run, then the medians.

usage: python3 benchmark/evidence/phases_v113.py REPO SCRATCH_DIR SCANNER..."""
import importlib, os, re, shutil, statistics, sys, time
from pathlib import Path


def load(scanner, scratch):
    name = "bp_" + re.sub(r"\W", "_", Path(scanner).stem)
    shutil.copyfile(scanner, Path(scratch, name + ".py"))
    if str(scratch) not in sys.path:
        sys.path.insert(0, str(scratch))
    return importlib.import_module(name)


def once(bp, repo, jobs):
    marks = []
    bp.Scanner.phase = lambda self, name: marks.append((name.split(" (")[0], time.perf_counter()))
    unawaited = bp.Scanner.__dict__.get("_unawaited") or bp.Scanner.check_js_unawaited
    bp.Scanner._unawaited = unawaited

    def mark(self, *a, **k):
        marks.append(("post-pool checks (unawaited, go, wrappers)", time.perf_counter()))
        return unawaited(self, *a, **k)
    bp.Scanner.check_js_unawaited = mark
    t0 = time.perf_counter()
    bp.Scanner(repo).run_static(jobs)
    marks.append(("end", time.perf_counter()))
    return {a[0]: round(b[1] - a[1], 2) for a, b in zip(marks, marks[1:])} | {"total": round(marks[-1][1] - t0, 2)}


def main():
    repo, scratch, *scanners = Path(sys.argv[1]).resolve(), sys.argv[2], *sys.argv[3:]
    mods = [load(s, scratch) for s in scanners]
    jobs = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    runs = {s: [] for s in scanners}
    for i in range(3):
        for s, bp in zip(scanners, mods):
            runs[s].append(once(bp, repo, jobs))
            print(f"run {i + 1} {Path(s).name}: {runs[s][-1]}", flush=True)
    for s in scanners:
        print(f"median {Path(s).name}: " + ", ".join(f"{k} {statistics.median(r[k] for r in runs[s]):.2f} s" for k in runs[s][0]))


if __name__ == "__main__":
    main()
