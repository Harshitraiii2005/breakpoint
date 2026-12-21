"""Where the scan time goes, for one scanner build on one repo.
1. --jobs 1: inclusive seconds per Scanner method and per helper on the per-file path, the parts of check_agents, and the
   slowest files (time inside scan_one).
2. The normal parallel run (default --jobs): seconds to the end of the worker pool, and from there to the end of
   run_static (the serial phase: unawaited, routes, contract, deploy, agents).
Timers wrap the functions, so nested calls also count inside their caller (inclusive time).
The scanner is loaded from a copy named bp_<n>.py in a scratch folder so pool workers can import it by name.

usage: python3 benchmark/evidence/profile_v113.py SCANNER REPO SCRATCH_DIR"""
import collections, functools, importlib, inspect, os, re, shutil, sys, time
from pathlib import Path

NAMED = ("check_agents", "check_hidden_unicode", "guarded", "check_agent_config", "check_agent_instructions", "agent_reading",
         "joined", "is_agent_file", "off_limits", "exfil_matches", "assess_command")


def load(scanner, scratch):
    name = "bp_" + re.sub(r"\W", "_", Path(scanner).stem)
    shutil.copyfile(scanner, Path(scratch, name + ".py"))
    sys.path.insert(0, str(scratch))
    return importlib.import_module(name)


def main():
    scanner, repo, scratch = sys.argv[1], Path(sys.argv[2]).resolve(), sys.argv[3]
    bp = load(scanner, scratch)
    spent, calls = collections.Counter(), collections.Counter()

    def timed(name, f):
        @functools.wraps(f)
        def w(*a, **k):
            t0 = time.perf_counter()
            try:
                return f(*a, **k)
            finally:
                spent[name] += time.perf_counter() - t0
                calls[name] += 1
        return w

    originals = {n: f for n, f in vars(bp.Scanner).items() if inspect.isfunction(f) and n not in ("__init__", "add", "push", "rel", "phase")}
    helpers = {n: getattr(bp, n) for n in ("agent_reading", "joined", "is_agent_file", "is_generated", "read_source", "list_files",
                                          "off_limits", "git_env", "exfil_matches") if inspect.isfunction(getattr(bp, n, None))}
    for n, f in originals.items():
        setattr(bp.Scanner, n, timed(n, f))
    for n, f in helpers.items():
        setattr(bp, n, timed(n, f))
    per_file, one = [], bp.scan_one

    def scan_one(args):
        t0 = time.perf_counter()
        try:
            return one(args)
        finally:
            per_file.append((time.perf_counter() - t0, args[1].relative_to(repo).as_posix()))

    bp.scan_one = scan_one
    t0 = time.perf_counter()
    sc = bp.Scanner(repo)
    sc.run_static(1)
    total = time.perf_counter() - t0
    pooled = sum(t for t, _ in per_file)
    print(f"== {Path(scanner).name} on {repo.name}: --jobs 1 total {total:.2f} s, {len(per_file)} files")
    print(f"   per-file work (scan_one, run serially) {pooled:.2f} s; everything else {total - pooled:.2f} s")
    print("   inclusive seconds per function (top 15):")
    for n, s in spent.most_common(15):
        print(f"     {s:8.2f}  {calls[n]:7d} calls  {n}")
    print("   named suspects:", ", ".join(f"{n} {spent[n]:.2f} s ({calls[n]} calls)" for n in NAMED if calls[n]) or "none present")
    if hasattr(bp, "KNOWN_IOC"):      # the parts of check_agents' loop over every text file, timed on the same texts
        texts = list(sc.text.items())
        for label, f in (("KNOWN_IOC.finditer over every text file", lambda p, s: next(bp.KNOWN_IOC.finditer(s), None)),
                         ("README_TRIGGER on README files", lambda p, s: p.name.lower().startswith("readme") and bp.README_TRIGGER.search(s)),
                         ("AGENT_CONFIG/AGENT_INSTRUCTIONS path match", lambda p, s: bp.AGENT_CONFIG.search(sc.rel(p)) or bp.AGENT_INSTRUCTIONS.search(sc.rel(p)))):
            t1 = time.perf_counter()
            for p, s in texts:
                f(p, s)
            print(f"   check_agents part: {label}: {time.perf_counter() - t1:.2f} s over {len(texts)} files")
    print("   slowest files in scan_one:")
    for s, f in sorted(per_file, reverse=True)[:5]:
        print(f"     {s:8.3f}  {f}")

    for n, f in originals.items():    # unwrapped again for the parallel run
        setattr(bp.Scanner, n, f)
    for n, f in helpers.items():
        setattr(bp, n, f)
    bp.scan_one = one
    marks, unawaited = {}, bp.Scanner.check_js_unawaited

    def mark_pool_end(self, *a, **k):
        marks.setdefault("pool_end", time.perf_counter())
        return unawaited(self, *a, **k)

    bp.Scanner.check_js_unawaited = mark_pool_end
    jobs = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    t0 = time.perf_counter()
    bp.Scanner(repo).run_static(jobs)
    end = time.perf_counter()
    print(f"   parallel run (--jobs {jobs}): {end - t0:.2f} s = index + pool {marks['pool_end'] - t0:.2f} s, then serial phase {end - marks['pool_end']:.2f} s")


if __name__ == "__main__":
    main()
