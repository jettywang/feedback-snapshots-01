"""Console entry point ``loc-ops`` for the locops distribution."""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
from pathlib import Path

import locops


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
        "instrument": "generated-launcher:loc-ops",
        "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "distribution": "locops",
        "version": locops.__version__,
        "entry_module_file": __file__,
        "loaded_package_file": locops.__file__,
        "argv0": sys.argv[0],
        "sys_executable": sys.executable,
        "pythonpath_env": os.environ.get("PYTHONPATH"),
        "sys_path": list(sys.path),
        "cwd": os.getcwd(),
    }
    _append_load_record(record)
    print(f"[loc-ops] locops=={locops.__version__}")
    print(f"[loc-ops] loaded locops from: {locops.__file__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
