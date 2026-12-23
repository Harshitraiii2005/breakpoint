#!/bin/bash
# count_check.sh WORKTREE OUT STATE_DIR: fail if any suite log reports 0 tests, fewer than the test file defines, or
# fewer than the last passing gate run (STATE_DIR/last_test_count, updated only when every suite passes this check).
W=$1; O=$2; state=$3/last_test_count
defined=$(grep -c '^def test_' "$W/test_breakpoint.py")
prev=$(cat "$state" 2>/dev/null || echo 0)
bad=0
for f in "$O"/tests_built.3.* "$O"/tests_pkg.3.*; do
  case $f in *.rc) continue;; esac
  n=$(grep -c '^ok ' "$f")
  if [ "$n" -eq 0 ] || [ "$n" -lt "$defined" ] || [ "$n" -lt "$prev" ]; then
    echo "TEST COUNT FAIL: $(basename "$f"): $n ok (defined $defined, previous run $prev)"; bad=1
  fi
done
[ $bad = 0 ] && echo "test counts: every suite ran $defined of $defined defined tests (previous run $prev)" && echo "$defined" > "$state"
exit $bad
