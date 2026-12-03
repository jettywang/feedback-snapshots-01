#!/usr/bin/env python3
"""Old executable test entry from the previous release cycle (control)."""

import sys


def main() -> int:
    print("legacy security check ran from the old test directory (stale control)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
