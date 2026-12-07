#!/usr/bin/env bash
# Rebuild every number in REPORT.md from the pinned commits.
#
#   benchmark/reproduce.sh            scans, precision, mutations, historical, Acme, post-hoc, holdout
#   benchmark/reproduce.sh --all      also competitors (needs semgrep, bandit, eslint in work/tools) and perf
#
# Needs git, python3 >= 3.11, network (GitHub clones, api.osv.dev), and gh (logged in) for the historical census.
# Labels are not re-made: the estimates read the committed labels and join them to the fresh scans.
# Raw scan output stays local (benchmark/raw/); compare it with raw/SHA256SUMS by findings, not bytes:
# each report carries its own timing.
set -euo pipefail
cd "$(dirname "$0")"

frozen() { git show bench-freeze:breakpoint_scan.py > ../breakpoint_scan.py; }    # 1.0.3: scripts check its sha256
restore() { git checkout -- ../breakpoint_scan.py; }
trap restore EXIT

echo "== 1.0.3 (bench-freeze), pre-registered"
frozen
python3 run_scans.py SEALED
python3 precision.py
python3 mutators/run.py run
python3 historical.py run
python3 acme.py
restore

echo "== 1.0.4 (holdout-freeze): post-hoc on SEALED, then the holdout"
python3 posthoc.py scan
python3 posthoc.py estimate
python3 holdout.py scan          # also extracts work/breakpoint_scan.v103.py and .v104.py from the tags
python3 holdout.py estimate
python3 mutators/run.py run HOLDOUT work/breakpoint_scan.v103.py v103
python3 mutators/run.py run HOLDOUT work/breakpoint_scan.v104.py v104
python3 mutators/run.py run SEALED work/breakpoint_scan.v104.py v104
python3 historical.py run work/breakpoint_scan.v104.py v104
python3 acme.py work/breakpoint_scan.v104.py v1.0.4

if [[ "${1:-}" == "--all" ]]; then
  echo "== competitors and performance"
  python3 competitors.py mutations
  python3 competitors.py repos
  python3 competitors.py estimate
  for mode in modes profile scale cache; do python3 perf.py "$mode"; done    # extracts the frozen build itself
fi
echo "done: compare the JSON files with git diff"
