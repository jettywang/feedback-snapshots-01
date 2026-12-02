"""Console entry point ``loc-worker`` for the locprobe distribution."""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
from pathlib import Path

import locprobe


def _append_load_record(record: dict) -> None:
    log_path = os.environ.get("DEPLOY_DIAG_LOAD_LOG")
    if not log_path:
        return
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")


def main() -> int:
    record = {
        "instrument": "generated-launcher:loc-worker",
        "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "distribution": "locprobe",
        "version": locprobe.__version__,
        "entry_module_file": __file__,
        "loaded_package_file": locprobe.__file__,
        "argv0": sys.argv[0],
        "sys_executable": sys.executable,
        "pythonpath_env": os.environ.get("PYTHONPATH"),
        "sys_path": list(sys.path),
        "cwd": os.getcwd(),
    }
    _append_load_record(record)
    print(f"[loc-worker] locprobe=={locprobe.__version__}")
    print(f"[loc-worker] loaded locprobe from: {locprobe.__file__}")
    print(f"[loc-worker] interpreter: {sys.executable}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
