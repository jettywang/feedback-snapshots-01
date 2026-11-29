#!/usr/bin/env python3
"""Small, local build-like command used by the byproduct retention demo.

Emits temporary business information on stdout and stderr, writes an
allowlisted product file, and exits with a caller-selected status.
"""

import argparse
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--status", type=int, default=0)
    parser.add_argument("--out", default="dist/release.bin")
    args = parser.parse_args()

    print("build: started")
    print("release: artifact=dist/release.bin version=1.2.3")
    print("debug: temporary tenant=acme-internal request=7f3c2a")

    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"release-bytes\n")

    sys.stderr.write("build: wrote dist/release.bin\n")
    sys.stderr.write(
        "debug: signing material available at /run/secrets/release\n"
    )

    if args.status:
        print("error: simulated build failure")
        sys.stderr.write("error: simulated build failure\n")

    return args.status


if __name__ == "__main__":
    sys.exit(main())
