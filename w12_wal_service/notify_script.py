"""Tiny external "notification script" for end-to-end WAL-hook drills.

Invoked by :class:`w12_wal_service.notifiers.CommandNotifier` with
``request_id biz_key amount wal_frames`` positional arguments.

If the request id is listed in ``W12_NOTIFY_FAIL_IDS`` (comma separated) the
script exits with status 1 and writes a failure line to stderr, modelling a
broken notification script.  Otherwise it appends a delivery record to the
file named by ``W12_NOTIFY_LOG`` (when set) and exits 0.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) < 5:
        print("usage: notify_script.py REQUEST_ID BIZ_KEY AMOUNT FRAMES", file=sys.stderr)
        return 2
    request_id, biz_key, amount, frames = argv[1:5]
    fail_ids = {
        item.strip()
        for item in os.environ.get("W12_NOTIFY_FAIL_IDS", "").split(",")
        if item.strip()
    }
    if request_id in fail_ids:
        print(
            f"notify script: simulated failure delivering {request_id} "
            f"(biz={biz_key}, amount={amount})",
            file=sys.stderr,
        )
        return 1

    log_path = os.environ.get("W12_NOTIFY_LOG")
    if log_path:
        record = {
            "request_id": request_id,
            "biz_key": biz_key,
            "amount": int(amount),
            "wal_frames": int(frames),
            "ts": time.time(),
            "script": "notify_script",
        }
        with Path(log_path).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
    print(f"notify script: delivered {request_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
