#!/usr/bin/env python3
"""Transparent PEP 517 frontend for the setuptools-scm migration drill.

It calls the real backend hooks (setuptools.build_meta) through
pyproject_hooks, exactly like ``python -m build`` / ``pip wheel`` do, but
keeps the metadata-preparation directory on disk so the generated
``*.dist-info/METADATA`` can be compared against the final wheel.

The hooks run in fresh subprocesses with the interpreter running this
script.  Build-system requirements are NOT installed (this is the
``--no-build-isolation`` mode); the interpreter must already contain
setuptools, wheel and setuptools_scm.  See requirements-drill.txt.

Phases
------
prep   -> prepare_metadata_for_build_wheel(meta_dir)
wheel  -> build_wheel(wheel_dir, metadata_directory=meta_dir)

Each phase prints one JSON line on stdout:
    {"ok": true, "phase": "prep", "dist_info": "...", "metadata": "..."}
Failures propagate as a non-zero exit code with the backend traceback on
stderr, which the orchestrator captures into logs/.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _caller(project_dir: Path):
    try:
        from pyproject_hooks import BuildBackendHookCaller
    except ImportError as exc:  # pragma: no cover - environment guard
        raise SystemExit(
            "pyproject_hooks is required for the drill probe; "
            "install it with: pip install pyproject-hooks"
        ) from exc
    return BuildBackendHookCaller(str(project_dir), "setuptools.build_meta")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="phase", required=True)

    prep = sub.add_parser("prep", help="run prepare_metadata_for_build_wheel")
    prep.add_argument("--proj", required=True, type=Path)
    prep.add_argument("--meta-dir", required=True, type=Path)

    wheel = sub.add_parser("wheel", help="run build_wheel")
    wheel.add_argument("--proj", required=True, type=Path)
    wheel.add_argument("--wheel-dir", required=True, type=Path)
    wheel.add_argument("--meta-dir", type=Path, default=None)

    args = parser.parse_args(argv)
    proj = args.proj.resolve()
    if not (proj / "pyproject.toml").exists() and not (proj / "setup.py").exists():
        print(f"project directory has no pyproject.toml/setup.py: {proj}", file=sys.stderr)
        return 2

    caller = _caller(proj)

    if args.phase == "prep":
        meta_dir = args.meta_dir.resolve()
        meta_dir.mkdir(parents=True, exist_ok=True)
        dist_info = caller.prepare_metadata_for_build_wheel(str(meta_dir))
        metadata_path = meta_dir / dist_info / "METADATA"
        print(json.dumps({
            "ok": True,
            "phase": "prep",
            "dist_info": dist_info,
            "metadata": str(metadata_path),
            "metadata_exists": metadata_path.is_file(),
        }, ensure_ascii=False))
        return 0

    wheel_dir = args.wheel_dir.resolve()
    wheel_dir.mkdir(parents=True, exist_ok=True)
    meta_dir = args.meta_dir.resolve() if args.meta_dir else None
    wheel_name = caller.build_wheel(
        str(wheel_dir),
        metadata_directory=str(meta_dir) if meta_dir is not None else None,
    )
    wheel_path = wheel_dir / wheel_name
    print(json.dumps({
        "ok": True,
        "phase": "wheel",
        "wheel_name": wheel_name,
        "wheel": str(wheel_path),
        "wheel_exists": wheel_path.is_file(),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
