"""Check out every repo of one set at its pinned sha and scan it with the frozen breakpoint, once.

usage: python3 benchmark/run_scans.py SEALED|DEV

Raw output goes to benchmark/raw/ (not committed until disclosure ends, see PROTOCOL.md).
Its sha256 is appended to raw/SHA256SUMS and a summary to scans.json; both are committed.
A repo that already has raw output is never scanned again.
"""
import hashlib
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

B = Path(__file__).resolve().parent
SCANNER = B.parent / "breakpoint_scan.py"
RAW, WORK, LOG = B / "raw", B / "work", B / "scans.json"


def slug(repo):
    return repo["name"].replace("/", "__")


def checkout(repo):
    d = WORK / slug(repo)
    if not (d / ".git").exists():
        d.mkdir(parents=True)
        for args in (["init", "-q"], ["remote", "add", "origin", repo["url"]],
                     ["fetch", "-q", "--depth", "1", "origin", repo["sha"]], ["checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(["git", *args], cwd=d, check=True, capture_output=True)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, check=True, capture_output=True, text=True).stdout.strip()
    if head != repo["sha"]:
        sys.exit(f"{repo['name']}: checkout is at {head}, expected {repo['sha']}")
    return d


def main(which):
    frozen = json.loads((B / "env.json").read_text())["scanner_sha256"]
    if hashlib.sha256(SCANNER.read_bytes()).hexdigest() != frozen:
        sys.exit("breakpoint_scan.py differs from the frozen version in env.json")
    RAW.mkdir(exist_ok=True)
    log = json.loads(LOG.read_text()) if LOG.exists() else []
    for repo in json.loads((B / "repos.json").read_text())["repos"]:
        if repo["set"] != which:
            continue
        d = checkout(repo)
        for mode, extra in (("static", []), ("deps", ["--deps"])):
            out = RAW / f"{slug(repo)}.{mode}.json"
            if out.exists():
                print("already scanned, skipping:", out.name)
                continue
            t0 = time.monotonic()
            p = subprocess.run([sys.executable, str(SCANNER), "scan", str(d), "--format", "json", "-o", str(out), *extra],
                               capture_output=True, text=True)
            secs = round(time.monotonic() - t0, 2)
            if p.returncode not in (0, 1) or not out.exists():
                sys.exit(f"{repo['name']} {mode}: exit {p.returncode}\n{p.stderr[-3000:]}")
            data = json.loads(out.read_text())
            with open(RAW / "SHA256SUMS", "a") as f:
                f.write(f"{hashlib.sha256(out.read_bytes()).hexdigest()}  {out.name}\n")
            log.append({"repo": repo["name"], "set": which, "mode": mode, "sha": repo["sha"], "exit": p.returncode,
                        "seconds": secs, "files_scanned": data["stats"].get("files"), "findings": len(data["findings"]),
                        "by_severity": dict(Counter(f["sev"] for f in data["findings"])),
                        "stderr_tail": p.stderr.strip()[-300:], "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")})
            LOG.write_text(json.dumps(log, indent=1) + "\n")
            print(f"{repo['name']:34} {mode:6} exit {p.returncode} {secs:7}s {len(data['findings']):5} findings")


if __name__ == "__main__":
    main(sys.argv[1])
