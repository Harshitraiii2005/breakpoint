"""Compare two baseline_v113.py outputs: every scan's target, args, exit code, stats and full findings must be identical
(scan time is compared separately). Reads .json or .json.gz. Exit 0 when identical.

usage: python3 benchmark/evidence/findings_diff.py BASE_DIR NEW_DIR"""
import gzip
import json
import sys
from pathlib import Path


def load(d):
    out = {}
    for p in Path(d).rglob("*.json*"):
        raw = gzip.decompress(p.read_bytes()) if p.suffix == ".gz" else p.read_bytes()
        out[str(p.relative_to(d)).removesuffix(".gz")] = json.loads(raw)
    return out


def main(base, new):
    a, b = load(base), load(new)
    bad = sorted(set(a) ^ set(b))
    for name in bad:
        print(f"only in {'base' if name in a else 'new'}: {name}")
    for name in sorted(set(a) & set(b)):
        x, y = ({k: v for k, v in j.items() if k != "seconds"} for j in (a[name], b[name]))
        if x != y:
            bad.append(name)
            diff = [k for k in x if x[k] != y.get(k)]
            print(f"DIFFERENT {name}: {diff}; findings {len(x['findings'])} -> {len(y['findings'])}")
    n = sum(len(j["findings"]) for j in a.values())
    print(f"{len(a)} scans, {n} findings in base: " + ("IDENTICAL" if not bad else f"{len(bad)} differ"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
