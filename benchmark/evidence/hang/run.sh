#!/bin/zsh
# both modes side by side, 300 runs each, while one niced busy loop per core loads the machine for the whole run.
# Loaders start before PYTHONPATH is set, so the 60 s stack-dump sitecustomize reaches only the test and its workers.
S=/private/tmp/claude-501/s/603711350050/scratchpad; W=${1:-$S/wt-main}; cd $W
loaders=(); for c in $(seq $(sysctl -n hw.ncpu)); do nice -n 19 python3 -c "while True: pass" & loaders+=($!); done
export PYTHONPATH=$S/stress/site:$W
python3 $S/stress/stress.py 300 > $S/stress/built.out 2> $S/stress/built.err & b=$!
BREAKPOINT_TARGET=package python3 $S/stress/stress.py 300 > $S/stress/pkg.out 2> $S/stress/pkg.err & p=$!
wait $b; echo "built rc $?"; wait $p; echo "pkg rc $?"
echo "loaders still alive at the end: $(for l in $loaders; do kill -0 $l 2>/dev/null && echo x; done | wc -l | tr -d ' ') of ${#loaders}"
kill $loaders
for m in built pkg; do echo "$m: $(grep -c ' ok ' $S/stress/$m.out) runs ok, $(grep -c '^Traceback' $S/stress/$m.err) tracebacks, $(grep -c 'Timeout (0:01:00)' $S/stress/$m.err) stack dumps, last: $(tail -1 $S/stress/$m.out)"; done
