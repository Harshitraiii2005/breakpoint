# The intermittent test "hang": investigation, 2026-12-22

**Finding: no deadlock. Each of the three sightings was the Mac in clamshell sleep.** Processes don't run while the
machine sleeps, so a suite started just before the lid closed looked hung, then finished in a DarkWake window.

| Sighting | What was seen | Power log (`pmset_2026-12-22.txt`) |
|---|---|---|
| move 2 gates (`g2b`) | package suites ran every test, then "did not exit" | gate output last written 14:17:57; Clamshell Sleep 14:19:21, asleep (DarkWakes only) past 15:39; the 3.13 and 3.12 suites finished at 15:23:32 and 15:28:43, the DarkWakes at 15:23:31 and 15:28:41 |
| move 4.2 draft | both suites stopped in `test_parallel_matches_serial` with live workers | suites started about 20:40; asleep 20:40:31 to 20:50:01, FullWake 20:50:05; I killed them at about 20:50:45 (`hung_run_file_times.txt`) |
| stress run 2 | 13 runs, then nothing for about 15 minutes, no 60 s stack dump | started 21:32:51; asleep 21:32:52 to 22:03:39 (DarkWakes only); per-run times never above 1.60 s, because `time.monotonic` and faulthandler's timer stop while the machine sleeps |

## Stress (`run.sh`, `stress.py`, `sitecustomize.py`)

`test_parallel_matches_serial` 300 times in each mode side by side, one `nice 19` busy loop per core (10) for the whole
run, and `faulthandler.dump_traceback_later(60, exit=True)` re-armed per run in the test process and armed in every
pool worker (through `sitecustomize`, loaded only by the test processes).

- Result (`stress_summary.txt`): 300/300 runs in both modes; min 0.27 s, median 0.61 s, max 1.60 s (built); min 0.28,
  median 0.62, max 1.44 (package). All 10 loaders alive at the end.
- The 6 stack dumps and 20 tracebacks in `stress_*.err` are the harness: multiprocessing's `resource_tracker` is the
  one long-lived child, so the 60 s `sitecustomize` timer killed it ("process died unexpectedly, relaunching"), and the
  relaunched tracker then raised `KeyError` for semaphores it never registered. No test process or pool worker hung.
- An earlier stress attempt was invalid and is not counted: `stress.py` had no `__main__` guard, so spawned workers
  re-ran it, crashed, and the scanner fell back to serial (the pool was never exercised); the loaders also loaded the
  `sitecustomize` and died after 60 s.

Checked as asked: the per-file CPU budget (`ITIMER_VIRTUAL`, disarmed in `scan_one`'s `finally`), result-queue
backpressure, shutdown waiting on a stuck worker, spawn (macOS, these runs) vs fork (Linux, CI 3.11 to 3.14): no run
under any of these conditions hung. Fork, on Linux (`ci_fork_stress.txt`, one-off CI run 51124894639 on `ubuntu-latest`, start method asserted to be
`fork`): 100/100 runs in each mode on 3.11, 3.12 and 3.13, slowest 0.27 s, 0 worker tracebacks.

## Safety net, whatever the cause

`breakpoint/core/pool.py` `pool_map`: if no chunk of 32 files finishes for `Settings.worker_timeout` (900 s) of
`time.monotonic` time (which stops during sleep, so a closed lid isn't a stall), the workers are killed and reaped, the
finished results are kept, and the scan ends with `BREAKPOINT-TIMEOUT` and `stats.not_analyzed`; later passes don't
run, and the exit code is 1 whatever `--fail-on` says. `test_stuck_workers_end_the_scan` blocks real workers in
`time.sleep(30)`: `pool_map` returns in about 1 s with no worker left alive.
