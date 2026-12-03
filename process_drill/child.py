"""Local, network-free fixture process used by the integration drill.

It interleaves writes to stdout (machine-readable status for the consumer)
and stderr (one full WARNING record for the on-call archive), then exits
with a nonzero status. All content sizes are fixed so the consumer can
deliberately stop after reading exactly half of the warning.
"""
from __future__ import annotations

import sys

# A 4 KiB single warning record: one write(2), one newline-terminated record.
WARNING_BODY = "W" * 4095
FULL_WARNING = b"WARN " + WARNING_BODY.encode("ascii") + b"\n"
EXIT_STATUS = 3


def main() -> int:
    out = sys.stdout.buffer
    err = sys.stderr.buffer

    out.write(b"STATUS boot\n")
    out.flush()
    err.write(FULL_WARNING)
    err.flush()

    out.write(b"STATUS done\n")
    out.flush()
    return EXIT_STATUS


if __name__ == "__main__":
    raise SystemExit(main())
