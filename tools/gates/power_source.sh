#!/bin/bash
# power_source.sh: the source pmset says the Mac draws from now ("AC Power", "Battery Power"). PMSET overrides pmset.
"${PMSET:-pmset}" -g batt | sed -n "1s/.*'\(.*\)'.*/\1/p"
