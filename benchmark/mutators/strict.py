"""Re-score mutation results strictly: a detection doesn't count when the clean baseline already had a finding of the
same rule on the same file and line. Those only changed their message (a CONTRACT-* message names the method), which
changes the fingerprint, so run.py counted them as new.

usage: python3 benchmark/mutators/strict.py SET SCANNER TAG   ->  adds "strict" to <set>_mutation_results.TAG.json
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run import B, SETS, scan, sealed, workdir  # noqa: E402


def main(set_name, scanner, tag):
    path = B / ("mutation_results.json" if tag == "frozen" else f"{set_name.lower()}_mutation_results.{tag}.json")
    results = json.loads(path.read_text())
    base = {}
    for repo in sealed(set_name):
        base[repo["name"]] = {(f["rule"], f["file"], f["line"]) for f in scan(workdir(repo), Path(scanner).resolve())}
    for r in results:
        real = [n for n in r["near"] if (n[1], r["file"], n[2]) not in base[r["repo"]]]
        r["strict"] = bool(real)
    path.write_text(json.dumps(results, indent=1) + "\n")
    print(f"{set_name} {tag}: {sum(r['detected'] for r in results)} detected, {sum(r['strict'] for r in results)} strict, of {len(results)}")


if __name__ == "__main__":
    main(*sys.argv[1:])
