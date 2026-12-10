"""Subprocess worker for deterministic interruption drills.

Run as a module::

    python -m w12_wal_service.crash_worker \
        --db /path/drill.db --request-id B1 --biz-key LEDGER --amount 100 \
        --crash before_commit|after_commit [--notifier jsonl --notify-log /path/notify.jsonl]

At the selected boundary the worker calls ``os._exit(137)`` immediately, which
is equivalent to a hard process kill: no ``finally`` blocks, no connection
close and no SQLite shutdown.  The parent then reopens the database and runs
``WriteService.recover`` to observe the true durable boundary.
"""

from __future__ import annotations

import argparse
import os
import sys

from .notifiers import InMemoryNotifier, JsonlNotifier
from .service import CRASH_AFTER_COMMIT, CRASH_BEFORE_COMMIT, WriteService


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="W12 crash-drill worker")
    parser.add_argument("--db", required=True)
    parser.add_argument("--request-id", required=True)
    parser.add_argument("--biz-key", required=True)
    parser.add_argument("--amount", type=int, required=True)
    parser.add_argument(
        "--crash",
        choices=(CRASH_BEFORE_COMMIT, CRASH_AFTER_COMMIT),
        required=True,
    )
    parser.add_argument("--notifier", choices=("memory", "jsonl"), default="memory")
    parser.add_argument("--notify-log", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.notifier == "jsonl":
        if not args.notify_log:
            raise SystemExit("--notify-log is required with --notifier jsonl")
        notifier = JsonlNotifier(args.notify_log)
    else:
        notifier = InMemoryNotifier()

    # auto_recover=False: the worker is a single short-lived request and must
    # not finalize the crash window it is about to create.
    service = WriteService(args.db, notifier=notifier, auto_recover=False)

    def crash(phase: str, request_id: str) -> None:
        if phase == args.crash:
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(137)

    try:
        result = service.submit(
            args.request_id, args.biz_key, args.amount, crash=crash
        )
        print("WORKER_RESULT " + repr(result.as_dict()), flush=True)
    finally:
        service.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
