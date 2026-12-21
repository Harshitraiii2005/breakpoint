"""The 1.1.3 behaviour baseline for the Phase 1 refactor: every scan's exit code, wall time and full JSON findings.
  - the 28 regression repos (benchmark/work clones, minus the holdout-5 set);
  - the hostile corpus (hostile_v113.H, each file in its own folder under one root), default and --untrusted;
  - the AI Hulud layout (hulud_repro_v113.LAYOUT) with the 7 MB and the 30-byte loader.
Scans run one at a time so the times can be compared; run with nothing else on the machine.

usage: python3 benchmark/evidence/baseline_v113.py SCANNER WORK_DIR SCRATCH_DIR OUT_DIR
       SCANNER: path to breakpoint_scan.py, or package:<repo root> to run python -m breakpoint"""
import json, os, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import hostile_v113, hulud_repro_v113        # noqa: E402  (their inputs only; scans run under __main__ there)


def write(root, files):
    for name, text in files.items():
        p = Path(root, name)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def scan(scanner, target, out, *args):
    # SCANNER is a path to the single file, or package:<repo root> for python -m breakpoint from that checkout
    if scanner.startswith("package:"):
        cmd, env = [sys.executable, "-m", "breakpoint"], {**os.environ, "PYTHONPATH": scanner[len("package:"):]}
    else:
        cmd, env = [sys.executable, scanner], None
    t0 = time.perf_counter()
    r = subprocess.run([*cmd, "scan", str(target), "--json", *args], capture_output=True, text=True, timeout=3600, env=env)
    seconds = round(time.perf_counter() - t0, 2)
    j = json.loads(r.stdout)
    out.write_text(json.dumps({"target": Path(target).name, "args": list(args), "exit": r.returncode, "seconds": seconds,
                               "stats": j.get("stats"), "findings": j["findings"]}, indent=0, ensure_ascii=False) + "\n")
    print(f"{out.stem}: exit {r.returncode}, {len(j['findings'])} findings, {seconds} s", flush=True)


def main():
    scanner, work, scratch, out = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
    (out / "regression").mkdir(parents=True, exist_ok=True)
    raw = (work.parent / "holdout5_repos.json").read_text()
    repos = [p for p in sorted(work.iterdir()) if "__" in p.name and p.name != "__pycache__" and p.name.replace("__", "/", 1) not in raw]
    assert len(repos) == 28, len(repos)
    for repo in repos:
        scan(scanner, repo, out / "regression" / f"{repo.name}.json")
    corpus = scratch / "hostile_corpus"
    write(corpus, {f"{i:03d}/{name.split('#')[0]}": text for i, (name, text) in enumerate(hostile_v113.H.items())})
    scan(scanner, corpus, out / "hostile_default.json")
    scan(scanner, corpus, out / "hostile_untrusted.json", "--untrusted")
    for label, loader in (("hulud_7mb", hulud_repro_v113.PAYLOAD + "// padding\n" * 636_400), ("hulud_30b", hulud_repro_v113.PAYLOAD)):
        write(scratch / label, {**hulud_repro_v113.LAYOUT, ".github/setup.js": loader})
        scan(scanner, scratch / label, out / f"{label}.json")


if __name__ == "__main__":
    main()
