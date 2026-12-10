"""Terminal entry points for the Python MCAP library.

Currently provides ``index-audit``, which reconciles the summary ChunkIndex
records with the physical chunks in the data section and reports the exact
coverage affected by a corrupted or incomplete index.

Examples
--------
python -m mcap index-audit recording.mcap
python -m mcap index-audit recording.mcap --deep --json
"""

import argparse
import json
import sys
from typing import List, Optional

from .index_diagnostics import audit_stream
from .reader import SeekingReader


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mcap",
        description="Inspect MCAP files and their chunk indexes.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser(
        "index-audit",
        help="Reconcile chunk indexes with physical chunks and report index damage.",
    )
    audit.add_argument("path", help="Path to the MCAP file to inspect.")
    audit.add_argument(
        "--deep",
        action="store_true",
        help="Parse every chunk's messages to verify the declared time coverage "
        "(reads and decompresses chunk payloads).",
    )
    audit.add_argument(
        "--json",
        action="store_true",
        help="Print the report as JSON instead of the human-readable table.",
    )
    audit.add_argument(
        "--window",
        nargs=2,
        type=int,
        metavar=("START_NS", "END_EXCLUSIVE_NS"),
        default=None,
        help="Also print which reconciled chunks overlap the half-open time window.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "index-audit":
        with open(args.path, "rb") as stream:
            reader = SeekingReader(stream)
            summary = reader.get_summary()
            report = audit_stream(stream, summary, deep=args.deep)
            if args.json:
                payload = report.to_dict()
                if args.window is not None:
                    start, end = args.window
                    payload["window"] = {"starting_at": start, "ending_before": end}
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                print(report.to_text())
                if args.window is not None:
                    start, end = args.window
                    overlapping = [
                        info
                        for info in report.physical_chunks
                        if not (
                            info.message_end_time < start
                            or info.message_start_time >= end
                        )
                    ]
                    print("")
                    print(
                        f"Window [{start}, {end}): {len(overlapping)} physical chunk(s) "
                        f"overlap the authoritative coverage:"
                    )
                    for info in overlapping:
                        print(
                            f"  offset {info.offset}: "
                            f"[{info.message_start_time}, {info.message_end_time}] "
                            f"{info.compression or 'uncompressed'}"
                        )
            return (
                0
                if not report.findings
                or all(finding.severity != "error" for finding in report.findings)
                else 2
            )

    parser.error(f"unknown command {args.command!r}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
