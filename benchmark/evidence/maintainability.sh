#!/bin/bash
# The 10 maintainability criteria of the quality brief, measured on the current checkout.
# usage: bash benchmark/evidence/maintainability.sh DEV_VENV > benchmark/evidence/q1_maintainability_baseline.txt
# DEV_VENV: a venv with the pinned dev tools (radon, mypy, ruff, coverage); they never ship with breakpoint.
set -u
V=$1; P=$V/bin/python
cd "$(dirname "$0")/../.."
echo "commit $(git rev-parse --short HEAD), breakpoint_scan.py sha256 $(shasum -a 256 breakpoint_scan.py | cut -c1-64)"
echo "tools: $($V/bin/radon --version 2>&1 | head -1) radon; $($V/bin/mypy --version); $($V/bin/ruff --version); $($P -m coverage --version | head -1)"
SRC="breakpoint_scan.py tools/check_release.py"

echo; echo "== 1. Largest module (target <= 600 lines)"
wc -l $SRC | sort -rn | head -3

echo; echo "== 2. Cyclomatic complexity per function, radon (target <= 15, none above 25)"
$V/bin/radon cc -j breakpoint_scan.py | $P -c '
import json, sys
def walk(bs):  # radon nests methods and closures inside their parent
    for b in bs:
        yield b
        yield from walk(b.get("methods", []))
        yield from walk(b.get("closures", []))
seen = {}  # radon lists a method both at top level and inside its class: count it once
for b in walk(b for f in json.load(sys.stdin).values() for b in f):
    if b["type"] in ("function", "method"):
        seen[(b.get("classname"), b["name"], b["lineno"])] = b
fns = list(seen.values())
worst = sorted(fns, key=lambda b: -b["complexity"])
c = [b["complexity"] for b in fns]
print("functions and methods:", len(fns), "; over 15:", sum(x > 15 for x in c), "; over 25:", sum(x > 25 for x in c))
for b in worst[:10]:
    print("  %4d  %s%s  line %d" % (b["complexity"], b["classname"] + "." if b.get("classname") else "", b["name"], b["lineno"]))'

echo; echo "== 3. mypy --strict (target: clean on core/ and engines/, rules/ typed); measured on the one module that exists"
$V/bin/mypy --strict --no-error-summary breakpoint_scan.py 2>&1 | grep -c ": error:" | sed 's/^/errors: /'
$V/bin/mypy --strict --no-error-summary breakpoint_scan.py 2>&1 | grep -oE "\[[a-z-]+\]$" | sort | uniq -c | sort -rn | head -8

echo; echo "== 4. ruff (target: clean, with a pinned config)"
ls ruff.toml .ruff.toml 2>/dev/null; grep -c "^\[tool.ruff" pyproject.toml | sed 's/^/[tool.ruff] sections in pyproject.toml: /'
$V/bin/ruff check --no-cache --statistics $SRC 2>&1 | tail -15
echo "ruff default rules, total: $($V/bin/ruff check --no-cache --output-format concise $SRC 2>/dev/null | grep -cE '^[^ ]+:[0-9]+:[0-9]+: ')"

echo; echo "== 5. Branch coverage (target >= 90% overall, >= 95% in core/); the CLI subprocesses and pool workers included"
C=$(mktemp -d); printf '[run]\nbranch = true\nparallel = true\nconcurrency = multiprocessing,thread\nsource = breakpoint_scan\ndata_file = %s/.coverage\n' "$C" > $C/rc
echo "import coverage; coverage.process_startup()" > $($P -c 'import site; print(site.getsitepackages()[0])')/zz_cov.pth
COVERAGE_PROCESS_START=$C/rc $P test_breakpoint.py > $C/tests.txt 2>&1; echo "test run exit $? ($(grep -c '^ok' $C/tests.txt) ok)"
rm -f $($P -c 'import site; print(site.getsitepackages()[0])')/zz_cov.pth
$P -m coverage combine --rcfile=$C/rc -q; $P -m coverage report --rcfile=$C/rc --precision=1 | tail -2

echo; echo "== 6. Mutation score, mutmut, on rules/ and engines/ (target >= 80%)"
echo "not measured: there is no rules/ or engines/ package yet; one test-suite run takes about 80 s, so mutating the 5,000-line file whole is not practical. Counts as not met."

echo; echo "== 7. Rules with a positive and a negative fixture in tests/rules/<RULE-ID>/ (target 100%)"
$P -c '
import sys; sys.path.insert(0, ".")
from pathlib import Path
import breakpoint_scan as b
ids = sorted(b.rule_ids())
have = [r for r in ids if Path("tests/rules", r).is_dir()]
print(f"rules: {len(ids)}; with a fixture folder: {len(have)} ({100 * len(have) / len(ids):.0f}%)")'

echo; echo "== 8. Adding a rule touches <= 2 files, following CONTRIBUTING.md only"
ls CONTRIBUTING.md 2>&1 | head -1
echo "today a rule is code in breakpoint_scan.py plus tests in test_breakpoint.py; there is no registry, and no CONTRIBUTING.md to follow. Counts as not met."

echo; echo "== 9. CI time (target < 10 min): the latest completed ci.yml runs on main"
gh run list --branch main --workflow ci.yml --status completed --limit 5 --json databaseId,headSha,createdAt,updatedAt,conclusion -q '.[] | "\(.databaseId) \(.headSha[0:7]) \(.conclusion) \(.createdAt) \(.updatedAt)"' | while read id sha c a b; do
  echo "run $id ($sha, $c): $(( ($(date -juf %Y-%m-%dT%H:%M:%SZ $b +%s) - $(date -juf %Y-%m-%dT%H:%M:%SZ $a +%s)) )) s"; done

echo; echo "== 10. Docs: CONTRIBUTING.md, ARCHITECTURE.md (with a diagram), an ADR per major decision"
for f in CONTRIBUTING.md ARCHITECTURE.md docs/adr; do [ -e $f ] && echo "$f: present" || echo "$f: missing"; done
