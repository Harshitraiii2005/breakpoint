#!/bin/bash
# gates.sh PR_WT MAIN_WT OUT: every per-PR gate, in order, each run alone; writes OUT/*.txt, exit 1 if a gate fails.
#   tests (3.11-3.13, built file and package; none may run fewer tests than before), findings and exit codes identical
#   to the baseline the PR's benchmark/BASELINE names (the newest pinned one) for main, the built file and the
#   package, scan time within 5% of main (median of 3 alternating rounds), the wheel ships only breakpoint_scan.py and
#   its demo scan works, then the scoreboard.
# Each timing round records its wall time, its CPU time (user+sys of its scans), its window in the power log and the
# power source at its start and end. A round is invalid if the Mac slept or woke in it, was not on AC power at either
# end, or switched to battery in between (round_check.sh); an invalid round is run once more, and the gate fails if
# that run is invalid too. Runs under caffeinate -i; refuses to start on battery or with uncommitted changes (in the
# PR, main or the runner's own checkout); fails if a stash appeared. integrity.txt names the runner, PR and main commits.
# Environment: BREAKPOINT_WORK (the benchmark/work clones, required), GATES_PYTHON (a python with the dev tools, for
# the scoreboard; default python3), GATES_DRY_RUN (set: pmset faked as AC, stops after the checks and the commits line
# of integrity.txt, before any test or timing round), GATES_STATE (where the last test count is kept; default ~/.cache/breakpoint-gates).
[ -z "$GATES_CAFFEINATED" ] && exec env GATES_CAFFEINATED=1 caffeinate -i "$0" "$@"
G=$(cd "$(dirname "$0")" && pwd); W=$1; M=$2; O=$3
WORK=${BREAKPOINT_WORK:?set BREAKPOINT_WORK to the benchmark/work clones}; DEVPY=${GATES_PYTHON:-python3}
STATE=${GATES_STATE:-$HOME/.cache/breakpoint-gates}; mkdir -p "$STATE"
now() { date "+%Y-%m-%d %H:%M:%S"; }
src=$("$G/power_source.sh"); [ -n "$GATES_DRY_RUN" ] && src="AC Power"  # dry run: pmset faked as AC
if [ "$src" != "AC Power" ]; then echo "REFUSED: the Mac is on '$src'; timing needs AC power (plug in, lid open)"; exit 3; fi
R=$(git -C "$G" rev-parse --show-toplevel)
for c in "$W" "$M" "$R"; do
  if [ -n "$(git -C "$c" status --porcelain)" ]; then echo "REFUSED: $c has uncommitted changes"; git -C "$c" status --short; exit 2; fi
done
stashes=$(git -C "$W" stash list | wc -l); started=$(now); started_on=$src
shas="runner $(git -C "$R" rev-parse HEAD) ($(git -C "$R" rev-parse --abbrev-ref HEAD)); PR $(git -C "$W" rev-parse HEAD); main $(git -C "$M" rev-parse HEAD)"
rm -rf "$O"; mkdir -p "$O"; fail=0; echo "commits: $shas" > "$O/integrity.txt"
if [ -n "$GATES_DRY_RUN" ]; then echo "dry run: stopped before the tests and timing rounds"; cat "$O/integrity.txt"; exit 0; fi
"$G/suites.sh" "$W" "$O/tests_built" > /dev/null || fail=1
BREAKPOINT_TARGET=package "$G/suites.sh" "$W" "$O/tests_pkg" > /dev/null || fail=1
{ echo "built file:"; cat "$O/tests_built"; echo "package:"; cat "$O/tests_pkg"; } > "$O/tests.txt"
"$G/count_check.sh" "$W" "$O" "$STATE" >> "$O/tests.txt" || fail=1  # 0 tests, fewer than defined or than last run

H=$W/benchmark/evidence/baseline_v113.py
round() {  # round VARIANT N: one timing round; CPU time in VARIANT_N.time, window and power source in VARIANT_N.window
  local v=$1 i=$2 sc
  case $v in main) sc=$M/breakpoint_scan.py;; built) sc=$W/breakpoint_scan.py;; package) sc=package:$W;; esac
  rm -rf "$O/${v}_$i" "$O/scratch_$v$i"; mkdir -p "$O/scratch_$v$i"
  local a pa; a=$(now); pa=$("$G/power_source.sh")
  (cd "$O" && /usr/bin/time -p -o "$O/${v}_$i.time" python3 "$H" "$sc" "$WORK" "$O/scratch_$v$i" "$O/${v}_$i" > "$O/${v}_$i.log" 2>&1) || fail=1
  printf '%s\n%s\n%s\n%s\n' "$a" "$(now)" "$pa" "$("$G/power_source.sh")" > "$O/${v}_$i.window"
}
for i in 1 2 3; do for v in main built package; do round $v $i; done; done
: > "$O/invalid_rounds.txt"
for i in 1 2 3; do for v in main built package; do
  for try in 1 2; do
    { read -r a; read -r b; read -r pa; read -r pb; } < "$O/${v}_$i.window"
    if "$G/round_check.sh" "$a" "$b" "$pa" "$pb" > "$O/${v}_$i.check"; then break; fi
    { echo "${v}_$i, try $try:"; cat "$O/${v}_$i.check"; } >> "$O/invalid_rounds.txt"
    [ $try = 2 ] && { echo "${v}_$i invalid again on its rerun: timing not trustworthy" >> "$O/invalid_rounds.txt"; fail=1; break; }
    round $v $i
  done
done; done

for r in main built package; do for i in 1 2 3; do
  echo "${r}_$i: $(python3 "$W/benchmark/evidence/findings_diff.py" "$W/benchmark/$(cat "$W/benchmark/BASELINE")" "$O/${r}_$i" 2>&1 | tail -1)"
done; done > "$O/findings.txt"
grep -vq IDENTICAL "$O/findings.txt" && fail=1
python3 - "$O" > "$O/timing.txt" <<'PY' || fail=1
import glob, json, statistics, sys
O = sys.argv[1]; wall, cpu, power = {}, {}, {}
for v in ("main", "built", "package"):
    for i in (1, 2, 3):
        wall.setdefault(v, []).append(round(sum(json.load(open(f))["seconds"] for f in glob.glob(f"{O}/{v}_{i}/**/*.json", recursive=True)), 2))
        t = dict(line.split() for line in open(f"{O}/{v}_{i}.time") if line.strip())
        cpu.setdefault(v, []).append(round(float(t["user"]) + float(t["sys"]), 2))
        w = open(f"{O}/{v}_{i}.window").read().splitlines()
        power.setdefault(v, []).append("AC" if w[2:4] == ["AC Power", "AC Power"] else f"{w[2]} -> {w[3]}")
base = statistics.median(wall["main"]); bad = 0
for v in wall:
    d = 100 * (statistics.median(wall[v]) / base - 1); bad |= d > 5
    dc = 100 * (statistics.median(cpu[v]) / statistics.median(cpu["main"]) - 1)
    print(f"{v}: wall {wall[v]}, median {statistics.median(wall[v]):.2f} s, {d:+.1f}% vs main; "
          f"cpu {cpu[v]}, median {statistics.median(cpu[v]):.2f} s, {dc:+.1f}% vs main; power {power[v]}")
sys.exit(bad)
PY

rm -rf "$O/wheel" "$O/wvenv"; (cd "$W" && python3 -m pip wheel -q --no-deps . -w "$O/wheel") > /dev/null 2>&1
python3 -m venv "$O/wvenv" && "$O/wvenv/bin/pip" -q install "$O"/wheel/*.whl > /dev/null 2>&1
d=$(mktemp -d "$O/demo.XXXX"); printf 'import os\n\nos.system(input())\n' > "$d/a.py"
"$O/wvenv/bin/breakpoint" scan "$d" --json > "$O/demo.json" 2>/dev/null; rc=$?
{ python3 -c "import zipfile,glob; print('wheel .py files:', sorted(n for n in zipfile.ZipFile(glob.glob('$O/wheel/*.whl')[0]).namelist() if n.endswith('.py')))"
  echo "version: $("$O/wvenv/bin/breakpoint" --version)"; echo "demo scan rc $rc, PY-CMD-INJECTION: $(grep -c '"PY-CMD-INJECTION"' "$O/demo.json")"; } > "$O/wheel.txt"
grep -q "\['breakpoint_scan.py'\]" "$O/wheel.txt" && [ $rc = 1 ] || fail=1
(cd "$W" && "$DEVPY" tools/scoreboard.py) > "$O/scoreboard.txt" 2>&1
rm -rf "$O"/scratch_* "$O/wheel" "$O/wvenv" "$O"/demo.*
{ if [ -s "$O/invalid_rounds.txt" ]; then echo "timing rounds run again (sleep or power change):"; cat "$O/invalid_rounds.txt"
  else echo "every timing round valid: AC power throughout, no sleep"; fi
  "$G/round_check.sh" "$started" "$(now)" "$started_on" "$("$G/power_source.sh")" | sed 's/^/whole run (outside the timing rounds it does not fail the gate): /'
  if [ "$(git -C "$W" stash list | wc -l)" != "$stashes" ]; then echo "STASH CREATED during the run:"; git -C "$W" stash list | head -3; fail=1
  else echo "no stash created during the run ($stashes before and after)"; fi; } >> "$O/integrity.txt"
cat "$O/tests.txt" "$O/findings.txt" "$O/timing.txt" "$O/wheel.txt" "$O/integrity.txt"; head -16 "$O/scoreboard.txt"; exit $fail
