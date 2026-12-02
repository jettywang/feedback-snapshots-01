#!/usr/bin/env python3
"""Local diagnostic launcher that records the ACTUAL loaded module location.

This is the independent "local launcher" instrument: given a module name it
resolves the spec through the normal import machinery (honouring the ambient
PYTHONPATH / sys.path supplied by the runtime config), imports it, and writes
a JSON record of where the interpreter actually loaded the code from.

Usage: python record_launcher.py <module-name>
"""

from __future__ import annotations

import datetime as _dt
import importlib
import importlib.util
import json
import os
import sys
from pathlib import Path


def append_record(record: dict) -> None:
    log_path = os.environ.get("DEPLOY_DIAG_LOAD_LOG")
    if not log_path:
        return
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")


def main(module_name: str) -> int:
    spec = importlib.util.find_spec(module_name)
    record: dict = {
        "instrument": "local-record-launcher",
        "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "requested_module": module_name,
        "argv": sys.argv,
        "sys_executable": sys.executable,
        "pythonpath_env": os.environ.get("PYTHONPATH"),
        "sys_path": list(sys.path),
        "spec_origin": spec.origin if spec is not None else None,
        "spec_submodule_search_locations": (
            list(spec.submodule_search_locations)
            if spec is not None and spec.submodule_search_locations
            else None
        ),
    }

    exit_code = 0
    if spec is None:
        record["import_error"] = f"ModuleNotFoundError: No module named {module_name!r}"
        exit_code = 3
    else:
        try:
            module = importlib.import_module(module_name)
            record["module_file"] = getattr(module, "__file__", None)
            record["version"] = getattr(module, "__version__", None)
        except Exception as exc:  # noqa: BLE001 - diagnostic tool must record any failure
            record["import_error"] = f"{type(exc).__name__}: {exc}"
            exit_code = 4

    append_record(record)
    print(json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: record_launcher.py <module-name>", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1]))
