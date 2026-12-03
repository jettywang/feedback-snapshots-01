"""Long-lived, network-free fixture for the forced-cleanup path.

Prints one ready line, ignores SIGTERM so a graceful terminate cannot reap it,
and sleeps until SIGKILL. Used to prove the controlled cleanup escalates to a
kill when a process refuses to leave on its own.
"""
from __future__ import annotations

import signal
import sys
import time


def main() -> int:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    sys.stdout.buffer.write(b"READY\n")
    sys.stdout.buffer.flush()
    while True:
        time.sleep(1.0)


if __name__ == "__main__":
    raise SystemExit(main())
