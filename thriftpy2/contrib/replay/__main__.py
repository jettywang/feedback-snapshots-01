"""Command line entry: ``python -m thriftpy2.contrib.replay``.

Reads one or more capture files (raw concatenated binary messages by default,
``--framed`` for length-framed recordings) and prints the business report as
JSON. Service names still registered are passed with ``--active`` as a
comma-separated list; every other complete multiplexed call is reported as
retired history and every incomplete/invalid capture gets its own located
error row.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .report import classify_stream


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m thriftpy2.contrib.replay",
        description="Classify offline Thrift binary replay captures.",
    )
    parser.add_argument("files", nargs="+", type=Path, help="capture file(s) to replay")
    parser.add_argument(
        "--active", default="", help="comma-separated list of registered service names"
    )
    parser.add_argument(
        "--framed", action="store_true", help="records use TFramedTransport length prefixes"
    )
    parser.add_argument(
        "--non-strict", action="store_true", help="accept legacy non-strict binary headers"
    )
    parser.add_argument(
        "--chunk-size", type=int, default=None, help="emulate fragmented reads of this many bytes"
    )
    parser.add_argument("--engine", choices=("wire", "protocol"), default="wire")
    parser.add_argument(
        "--text", action="store_true", help="print the human-readable report instead of JSON"
    )
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    active = [name for name in args.active.split(",") if name]
    reports = []
    exit_code = 0
    for path in args.files:
        data = path.read_bytes()
        report = classify_stream(
            data,
            active,
            framed=args.framed,
            strict_read=not args.non_strict,
            chunk_size=args.chunk_size,
            source=str(path),
            engine=args.engine,
        )
        if report.truncated or report.malformed:
            exit_code = 2
        if args.text and len(args.files) == 1:
            print(report.render_text())
        else:
            reports.append(report.to_dict())
    if not args.text or len(args.files) != 1:
        print(
            json.dumps(reports if len(reports) != 1 else reports[0], ensure_ascii=False, indent=2)
        )
    return exit_code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
