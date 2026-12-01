#!/usr/bin/env python3
"""Stage 1: install the fixture wheel with the checked-out ``installer`` lib.

This drives ``installer.install`` with ``SchemeDictionaryDestination`` and
bytecode levels disabled on purpose:

* the wheel's original RECORD is *not* copied as RECORD -- the installer
  skips that member and writes a fresh post-install RECORD from the hashes
  computed while writing each file (see installer/_core.py);
* bytecode generation is a separate stage (``03_bytecode_stage.py``) so the
  failure stage stays identifiable in the evidence ledger.

A recording destination subclasses ``write_to_fs`` to emit a per-object
copy ledger (archive member -> on-disk path -> recomputed hash/size).

Usage:
    python 02_install_with_installer.py --wheel W.whl --root DIR --stage-json OUT.json
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, str(SCRIPT_DIR.parent.parent / "src"))

import installer  # noqa: E402
from installer.destinations import SchemeDictionaryDestination  # noqa: E402
from installer.sources import WheelFile  # noqa: E402
from installer.utils import get_launcher_kind  # noqa: E402
from wf_lib import sha256_file  # noqa: E402


class RecordingDestination(SchemeDictionaryDestination):
    """Destination that records every ``write_to_fs`` call."""

    def __init__(self, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.copy_ledger: list[dict[str, object]] = []

    def write_to_fs(self, scheme, path, stream, is_executable):  # type: ignore[override]
        entry = super().write_to_fs(scheme, path, stream, is_executable)
        target = self._path_with_destdir(scheme, path)
        hash_value = entry.hash_.value if entry.hash_ is not None else None
        hash_name = entry.hash_.name if entry.hash_ is not None else None
        self.copy_ledger.append(
            {
                "stage": "copy_extract",
                "scheme": scheme,
                "archive_member": entry.path,
                "installed_path": str(target),
                "recorded_path": entry.path,
                "hash_algorithm": hash_name,
                "hash_value": hash_value,
                "size": entry.size,
                "executable": bool(is_executable),
                "role": (
                    "postinstall_record_rewrite"
                    if entry.path.endswith(".dist-info/RECORD")
                    else "wheel_member_copy"
                ),
            }
        )
        return entry


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", required=True, type=Path)
    parser.add_argument("--root", required=True, type=Path, help="install root (purelib)")
    parser.add_argument("--stage-json", required=True, type=Path)
    parser.add_argument(
        "--skip-validate",
        action="store_true",
        help="do not run WheelFile.validate_record before installing",
    )
    args = parser.parse_args()

    args.root.mkdir(parents=True, exist_ok=True)
    args.stage_json.parent.mkdir(parents=True, exist_ok=True)

    wheel_sha = sha256_file(args.wheel)
    started = time.time()
    validation: dict[str, object] = {"ran": not args.skip_validate}

    destination = RecordingDestination(
        scheme_dict={"purelib": str(args.root)},
        interpreter=sys.executable,
        script_kind=get_launcher_kind(),
        bytecode_optimization_levels=(),  # bytecode is run as its own stage
        overwrite_existing=True,
    )

    with WheelFile.open(args.wheel) as source:
        if not args.skip_validate:
            try:
                source.validate_record(validate_contents=True)
                validation["ok"] = True
                validation["issues"] = []
            except Exception as exc:  # noqa: BLE001 - record any validation failure
                validation["ok"] = False
                validation["error"] = repr(exc)
        installer.install(source, destination, {})

    stage_doc = {
        "stage_id": "01_copy_and_postinstall_record",
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": round(time.time() - started, 4),
        "tool": {
            "name": "installer",
            "version": getattr(installer, "__version__", "unknown"),
            "module_file": installer.__file__,
            "python_version": sys.version.split()[0],
            "python_executable": sys.executable,
            "platform": sys.platform,
        },
        "wheel": {
            "path": str(args.wheel),
            "filename": args.wheel.name,
            "sha256": wheel_sha,
            "size": args.wheel.stat().st_size,
        },
        "install_root": str(args.root),
        "scheme_mapping": {"purelib": str(args.root)},
        "bytecode_stage": {
            "executed_inside_installer": False,
            "reason": "SchemeDictionaryDestination.bytecode_optimization_levels=[]; "
            "bytecode generation is recorded separately by 03_bytecode_stage.py",
        },
        "original_record_handling": (
            "installer skips the wheel member named */RECORD and writes a fresh "
            "post-install RECORD at <root>/<dist-info>/RECORD"
        ),
        "record_validation_against_original_record": validation,
        "copied_objects": destination.copy_ledger,
        "copied_count": len(destination.copy_ledger),
    }

    args.stage_json.write_text(
        json.dumps(stage_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"[02] installer {stage_doc['tool']['version']} copied "
        f"{len(destination.copy_ledger)} objects into {args.root}"
    )
    print(f"[02] stage ledger -> {args.stage_json}")
    if not validation.get("ok", True):
        print(f"[02] WARNING: original RECORD validation reported: {validation['error']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
