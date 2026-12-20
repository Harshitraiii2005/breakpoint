#!/usr/bin/env bash
# Rebuild every number in REPORT.md from the pinned commits.
#
#   benchmark/reproduce.sh            scans, precision, mutations, historical, Acme, post-hoc, both holdouts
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

echo "== 1.0.5 (holdout2-freeze): holdout 2, then post-hoc"
python3 holdout.py scan 2        # extracts work/breakpoint_scan.v105.py from its tag
python3 holdout.py estimate 2
for v in v104 v105; do python3 mutators/run.py run HOLDOUT2 work/breakpoint_scan.$v.py $v; done
python3 mutators/run.py run HOLDOUT work/breakpoint_scan.v105.py v105
python3 mutators/run.py run SEALED work/breakpoint_scan.v105.py v105
python3 historical.py run work/breakpoint_scan.v105.py v105
python3 acme.py work/breakpoint_scan.v105.py v1.0.5

echo "== 1.1.0 (commit 5ab30e8): the original 51 post-hoc, then historical set 2"
git show v1.0.8:breakpoint_scan.py > work/breakpoint_scan.v108.py
git show 5ab30e8:breakpoint_scan.py > work/breakpoint_scan.v110.py
for v in v108 v110; do    # finished advisories are skipped: move the committed *_results.$v.json away to scan them again
  python3 historical.py run work/breakpoint_scan.$v.py $v
  python3 historical.py run2 work/breakpoint_scan.$v.py $v
done
python3 newrules110.py estimate

echo "== 1.1.1 (commit fd50abc): holdout 4, then post-hoc on the 20 earlier repos (checkouts in work/pinned)"
python3 holdout.py scan 4        # extracts work/breakpoint_scan.v110.py and .v111.py from their commits
python3 holdout.py estimate 4
for v in v110 v111; do
  python3 mutators/run.py run HOLDOUT4 work/breakpoint_scan.$v.py $v
  python3 mutators/strict.py HOLDOUT4 work/breakpoint_scan.$v.py $v
done
python3 labelled.py work/breakpoint_scan.v111.py

echo "== 1.1.2 (tag holdout5-freeze): holdout 5"
python3 holdout.py scan 5        # extracts work/breakpoint_scan.v111.py and .v112.py from git
python3 holdout.py estimate 5
for v in v111 v112; do
  python3 mutators/run.py run HOLDOUT5 work/breakpoint_scan.$v.py $v
  python3 mutators/strict.py HOLDOUT5 work/breakpoint_scan.$v.py $v
done

echo "== strict mutation scoring (REPORT.md, Correction)"
python3 mutators/strict.py SEALED work/breakpoint_scan.v103.py frozen
for v in v104 v105; do python3 mutators/strict.py SEALED work/breakpoint_scan.$v.py $v; done
for v in v103 v104 v105; do python3 mutators/strict.py HOLDOUT work/breakpoint_scan.$v.py $v; done
for v in v104 v105; do python3 mutators/strict.py HOLDOUT2 work/breakpoint_scan.$v.py $v; done

if [[ "${1:-}" == "--all" ]]; then
  echo "== competitors and performance"
  python3 competitors.py mutations
  python3 competitors.py repos
  python3 competitors.py estimate
  for mode in modes profile scale cache; do python3 perf.py "$mode"; done    # extracts the frozen build itself
fi
echo "done: compare the JSON files with git diff"
