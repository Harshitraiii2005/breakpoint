"""stress.py N: test_parallel_matches_serial N times; a 60 s no-progress timer (re-armed per run) dumps every stack.
The loop sits under the main guard: spawned pool workers import this file as __mp_main__ and must not run it."""
import faulthandler
import sys
import time

import test_breakpoint as t

if __name__ == "__main__":
    for i in range(1, int(sys.argv[1]) + 1):
        faulthandler.dump_traceback_later(60, exit=True)
        t0 = time.monotonic()
        t.test_parallel_matches_serial()
        print(f"run {i} ok {time.monotonic() - t0:.2f}s", file=sys.__stdout__, flush=True)
    faulthandler.cancel_dump_traceback_later()
    print("ALL OK", file=sys.__stdout__, flush=True)
