#!/bin/bash
# round_check.sh START END START_POWER END_POWER: is a timing round's measurement trustworthy? START and END are
# "YYYY-MM-DD HH:MM:SS" (local time); START_POWER and END_POWER are the power source pmset gave then ("AC Power").
# Exit 1, printing why, if the Mac slept or woke in that window (processes stop while it sleeps), was not on AC power at
# either end, or switched to battery in between (the CPU runs slower on battery). PMSET overrides pmset, for tests.
P=${PMSET:-pmset}; bad=0
ev=$("$P" -g log | awk -v a="$1" -v b="$2" '{t=$1" "$2} t>=a && t<=b && ($4=="Sleep" || $4=="Wake" || $4=="DarkWake" || /Using (Batt|BATT)/) {print}')
if [ "$3" != "AC Power" ] || [ "$4" != "AC Power" ]; then echo "POWER: '$3' at the start, '$4' at the end (needs AC Power at both)"; bad=1; fi
if [ -n "$ev" ]; then echo "SLEEP/WAKE OR BATTERY from $1 to $2:"; echo "$ev" | cut -c1-120; bad=1; fi
[ $bad = 0 ] && echo "AC power throughout, no sleep or wake events from $1 to $2"
exit $bad
