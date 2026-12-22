"""python -m breakpoint: the same command as `breakpoint` and `python breakpoint_scan.py`."""

import sys

from breakpoint.legacy import main

if __name__ == "__main__":
    sys.exit(main())
