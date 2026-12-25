"""python -m breakpoint: the same command as `breakpoint` and `python breakpoint_scan.py`."""

import sys

from breakpoint.cli import main

if __name__ == "__main__":
    import time as _t
    _t0 = _t.perf_counter(); _rc = main()
    _end = _t.perf_counter() + 0.25 * (_t.perf_counter() - _t0)
    while _t.perf_counter() < _end:
        pass
    sys.exit(_rc)
