"""Command line entry point for the wheel provenance backend and verifier."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .backend import install_wheel_with_provenance
from .verify import verify_installation


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m wheel_provenance.cli",
        description="Install a wheel with explicit publisher/deployer metadata attribution.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    install = sub.add_parser("install", help="install a wheel with provenance metadata")
    install.add_argument("--wheel", required=True, type=Path, help="path to the .whl")
    install.add_argument(
        "--target", required=True, type=Path, help="target prefix directory"
    )
    install.add_argument(
        "--caller-metadata",
        required=True,
        type=Path,
        help="caller-supplied local metadata JSON (approval provenance)",
    )
    install.add_argument(
        "--overwrite", action="store_true", help="overwrite existing target files"
    )
    install.add_argument(
        "--skip-wheel-validation",
        action="store_true",
        help="do not validate the wheel RECORD before installing",
    )

    verify = sub.add_parser("verify", help="verify an installed target on disk")
    verify.add_argument("--target", required=True, type=Path, help="target prefix")
    verify.add_argument("--wheel", type=Path, help="original wheel for parity checks")
    verify.add_argument(
        "--caller-metadata", type=Path, help="caller metadata JSON for source match"
    )
    verify.add_argument("--json", action="store_true", help="emit a JSON report")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "install":
        result = install_wheel_with_provenance(
            wheel=args.wheel,
            target=args.target,
            caller_metadata=args.caller_metadata,
            overwrite_existing=args.overwrite,
            validate_wheel=not args.skip_wheel_validation,
        )
        print(f"installed {result.wheel_path.name}")
        print(f"  purelib      : {result.purelib}")
        print(f"  dist-info    : {result.dist_info_dir}")
        print(f"  RECORD       : {result.record_path}")
        print(f"  provenance   : {result.manifest_path}")
        overlaps = result.manifest.get("overlaps", [])
        print(f"  overlaps      : {len(overlaps)} same-purpose declaration group(s)")
        for overlap in overlaps:
            print(
                f"    - purpose={overlap['purpose']} rule={overlap['rule']} "
                f"artifact={overlap['artifact_authority']} "
                f"deployment={overlap['deployment_authority']}"
            )
        return 0

    if args.command == "verify":
        report = verify_installation(
            target=args.target,
            wheel=args.wheel,
            caller_metadata=args.caller_metadata,
        )
        if args.json:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        else:
            for line in report.lines():
                print(line)
            print(
                "\nRESULT: "
                + ("ALL CHECKS PASSED" if report.ok else "VERIFICATION FAILED")
            )
        return 0 if report.ok else 1

    return 2  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
