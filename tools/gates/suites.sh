#!/bin/bash
# suites.sh DIR OUTFILE: the test suite on Python 3.11, 3.12 and 3.13, side by side. A suite still running after
# 600 s gets SIGABRT, so faulthandler writes every thread's stack to its log (a hang is then diagnosable, not silent).
d=$1 out=$2; cd "$d" || exit 2; export PYTHONFAULTHANDLER=1
for v in 3.11 3.12 3.13; do
  ( "python$v" test_breakpoint.py > "$out.$v" 2>&1 & pid=$!
    ( sleep 600; kill -0 $pid 2>/dev/null && { echo "WATCHDOG: still running after 600 s, SIGABRT" >> "$out.$v"; kill -ABRT $pid; } ) & dog=$!
    wait $pid; echo $? > "$out.$v.rc"; kill $dog 2>/dev/null ) &
done; wait
bad=0
for v in 3.11 3.12 3.13; do
  echo "python$v: $(grep -c '^ok' "$out.$v") ok, exit $(cat "$out.$v.rc")$(grep -q WATCHDOG "$out.$v" && echo ', HUNG (stacks in log)')"
  [ "$(cat "$out.$v.rc")" = 0 ] || bad=1
done > "$out"; cat "$out"; exit $bad
