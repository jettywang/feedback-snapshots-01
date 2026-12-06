#!/usr/bin/env python3
"""Probe setuptools-scm derived SCM state and full version for one checkout.

This is the measurement probe for the scm-parity lab. It uses the same
Configuration -> workdir -> ScmVersion -> format_version pipeline as the
setuptools integration, so the reported fields are exactly the inputs the
build hook uses.

Environment:
  SOURCE_DATE_EPOCH          fixed build time (UTC epoch seconds)
  SETUPTOOLS_SCM_OVERRIDES   TOML overrides for Configuration fields, e.g.
                             '{local_scheme = "no-local-version"}'
  SETUPTOOLS_SCM_WRITE_TO_SOURCE=0  do not write _version.py into the tree

Usage:
  python probe_scm.py --root CHECKOUT [--config PATH] [--label NAME]
Prints a single JSON object on stdout.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import timezone
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, help="checkout / project root")
    parser.add_argument(
        "--config",
        default=None,
        help="path to a pyproject.toml-style config with [tool.setuptools_scm]; "
        "defaults to <root>/pyproject.toml",
    )
    parser.add_argument("--label", default="", help="free-form cell label")
    args = parser.parse_args()

    from importlib.metadata import version as dist_version

    from vcs_versioning._environment import VcsEnvironment
    from vcs_versioning._version_schemes import format_version

    root = str(Path(args.root).resolve())
    config_path = args.config or os.path.join(root, "pyproject.toml")

    env = VcsEnvironment.from_env("SETUPTOOLS_SCM")
    config = env.build_config(name=config_path, root=root)

    workdir = config.discover_workdir()
    if workdir is None:
        raise SystemExit(f"ERROR: no SCM workdir discovered under {root}")

    scm_version = workdir.get_scm_version()
    if scm_version is None:
        raise SystemExit(f"ERROR: could not derive ScmVersion for {root}")

    full_version = format_version(scm_version)
    time_utc = scm_version.time.astimezone(timezone.utc)

    def safe_str(value: object) -> str | None:
        return None if value is None else str(value)

    payload = {
        "label": args.label,
        "root": root,
        "config_path": str(Path(config_path).resolve()),
        "tool": {
            "setuptools_scm_dist": dist_version("setuptools-scm"),
            "vcs_versioning_dist": dist_version("vcs-versioning"),
            "python": sys.version.split()[0],
            "platform": sys.platform,
        },
        "environment": {
            "SOURCE_DATE_EPOCH": os.environ.get("SOURCE_DATE_EPOCH"),
            "SETUPTOOLS_SCM_OVERRIDES": os.environ.get("SETUPTOOLS_SCM_OVERRIDES"),
        },
        "config": {
            "version_scheme": safe_str(config.version_scheme),
            "local_scheme": safe_str(config.local_scheme),
            "tag_regex": str(config.tag.regex.pattern),
        },
        "scm_state": {
            "tag": str(scm_version.tag),
            "tag_public": str(scm_version.tag.public),
            "distance": scm_version.distance,
            "node_raw": scm_version.node,
            "node_output": scm_version.short_node,
            "dirty": scm_version.dirty,
            "branch": scm_version.branch,
            "node_date": (
                scm_version.node_date.isoformat()
                if scm_version.node_date is not None
                else None
            ),
            "build_time_utc": time_utc.isoformat(),
            "exact_tag_checkout": scm_version.exact,
        },
        "version": full_version,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
