"""Rebuild the timing corpus (benchmark/work) in CI: the 28 regression repos of the pinned baseline, each a shallow
checkout of the commit tools/gates/ci_corpus_pins.json names. A repo already checked out at that commit, with no
changes, is kept, so a cached benchmark/work makes this a no-op.

usage: python3 tools/gates/ci_corpus.py REPO_ROOT WORK_DIR
Fails if the pin list doesn't cover exactly the repos in the regression set of benchmark/BASELINE."""
import glob
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def pins(root):
    bench = Path(root, "benchmark")
    baseline = (bench / "BASELINE").read_text().strip()
    gz = glob.glob(str(bench / baseline / "regression" / "*.json.gz"))
    wanted = sorted(Path(p).name[: -len(".json.gz")] for p in gz)
    p = json.loads(Path(root, "tools/gates/ci_corpus_pins.json").read_text())
    if sorted(p["repos"]) != wanted:
        sys.exit(f"ci_corpus_pins.json lists {len(p['repos'])} repos; {baseline} has {len(wanted)}: "
                 f"missing {sorted(set(wanted) - set(p['repos']))}, extra {sorted(set(p['repos']) - set(wanted))}")
    return p["repos"]


def git(d, *args):
    return subprocess.run(["git", *args], cwd=d, check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}).stdout.strip()


def main():
    root, work = Path(sys.argv[1]), Path(sys.argv[2])
    work.mkdir(parents=True, exist_ok=True)
    for name, pin in pins(root).items():
        d, sha = work / name, pin["sha"]
        if (d / ".git").is_dir():
            try:
                if git(d, "rev-parse", "HEAD") == sha and not git(d, "status", "--porcelain"):
                    print(f"{name}: cached at {sha[:12]}")
                    continue
            except subprocess.CalledProcessError:
                pass
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir()
        git(d, "init", "-q")
        git(d, "remote", "add", "origin", pin["url"])
        git(d, "fetch", "-q", "--depth", "1", "origin", sha)
        git(d, "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD")
        if git(d, "rev-parse", "HEAD") != sha:
            sys.exit(f"{name}: checked out {git(d, 'rev-parse', 'HEAD')}, expected {sha}")
        print(f"{name}: fetched {sha[:12]}")


if __name__ == "__main__":
    main()
