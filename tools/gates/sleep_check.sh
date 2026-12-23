#!/bin/bash
# sleep_check.sh START END ("YYYY-MM-DD HH:MM:SS", local time): print the Sleep/Wake/DarkWake events pmset logged in
# that window; exit 1 if there were any (processes don't run while the Mac sleeps, so a timing in it isn't trustworthy).
ev=$(pmset -g log | awk -v a="$1" -v b="$2" '{t=$1" "$2} t>=a && t<=b && ($4=="Sleep" || $4=="Wake" || $4=="DarkWake") {print $1, $2, $4}')
if [ -n "$ev" ]; then echo "SLEEP/WAKE from $1 to $2:"; echo "$ev"; exit 1; fi
echo "no sleep or wake events from $1 to $2"
