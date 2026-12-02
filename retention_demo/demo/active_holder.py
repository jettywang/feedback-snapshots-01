#!/usr/bin/env python3
"""Long-lived third job holder that owns an active retention session.

Creates a session directory under the shared retention root, writes an
evidence sentinel and holds the exclusive ``session.lock`` flock until it is
terminated by the orchestrator.  This stands in for *another* regression job
on the shared build machine whose temporary space must never be reaped by the
two demo collection processes.

Prints one JSON line on stdout with the witness paths, then idles.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pytest_retention.core import (  # noqa: E402
    RetentionRoot,
    job_holder_info,
    write_json_atomic,
)


def main() -> int:
    retention_root = Path(sys.argv[1])
    job_id = sys.argv[2] if len(sys.argv) > 2 else f"other-job-{os.getpid()}"
    hold_seconds = float(sys.argv[3]) if len(sys.argv) > 3 else 600.0

    root = RetentionRoot(retention_root)
    holder = job_holder_info()
    holder["job_id"] = job_id
    holder["holder"] = "other-active-job-owner"
    session = root.create_session(holder)

    witness_dir = session.path / "cases" / "other-active-evidence"
    witness_dir.mkdir(parents=True, exist_ok=True)
    sentinel = witness_dir / "other-active-evidence.txt"
    sentinel.write_text(
        f"Active third-party job directory.\n"
        f"pid={os.getpid()} job_id={job_id} host={holder['hostname']}\n"
        f"This directory must survive every concurrent prune.\n",
        encoding="utf-8",
    )
    state = {
        "session_id": session.session_id,
        "session_dir": str(session.path),
        "sentinel": str(sentinel),
        "pid": os.getpid(),
        "job_id": job_id,
        "sha256": __import__("hashlib").sha256(sentinel.read_bytes()).hexdigest(),
    }
    write_json_atomic(session.path / "holder-state.json", state)
    print(json.dumps(state, ensure_ascii=False), flush=True)

    deadline = time.time() + hold_seconds
    while time.time() < deadline:
        time.sleep(0.2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
