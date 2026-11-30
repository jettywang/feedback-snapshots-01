"""Command line entry point for the offline adapter rehearsal."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .common import dump_json, load_json, rehearsal_path, repo_path, relative
from .compare import compare_runs
from .profile import load_profile
from .receipts import replay_manifest, replay_receipts
from .report import render_markdown
from .runner import run_profile


def _default_config(name: str) -> str:
    return str(rehearsal_path("configs", name))


def rehearse(before_config: str, after_config: str, output_dir: Path, markdown_path: Path) -> dict:
    before_run = run_profile(before_config)
    after_run = run_profile(after_config)

    before_profile = load_profile(before_config)
    after_profile = load_profile(after_config)

    after_receipts = replay_receipts(after_profile, after_run["samples"])
    historical_receipts = replay_manifest(
        Path(before_profile["_receipts_path"]),
        after_profile,
        after_run["samples"],
    )
    for receipt in historical_receipts:
        receipt["origin_profile"] = before_profile["profile_id"]
        receipt["replayed_under"] = after_profile["profile_id"]
    for receipt in after_receipts:
        receipt["origin_profile"] = after_profile["profile_id"]
        receipt["replayed_under"] = after_profile["profile_id"]

    comparison = compare_runs(before_run, after_run)
    comparison["receipts"] = {"before": historical_receipts, "after": after_receipts}
    comparison["network"] = {
        "before": before_run["network_guard"],
        "after": after_run["network_guard"],
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    dump_json(output_dir / "v1-run.json", before_run)
    dump_json(output_dir / "v2-run.json", after_run)
    dump_json(output_dir / "comparison.json", comparison)

    markdown = render_markdown(comparison, historical_receipts + after_receipts)
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(markdown + "\n", encoding="utf-8")

    return comparison


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m deploy.rehearsal",
        description="Compare two ncclient adapter profiles without contacting a device.",
    )
    parser.add_argument("--before", default=_default_config("adapters-v1.json"))
    parser.add_argument("--after", default=_default_config("adapters-v2.json"))
    parser.add_argument(
        "--output-dir",
        default=str(rehearsal_path("results")),
        help="directory for machine-readable run output",
    )
    parser.add_argument(
        "--markdown",
        default=str(repo_path("deploy", "rehearsal", "ADAPTER-UPGRADE-REHEARSAL.md")),
        help="markdown report path",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if a network connection was attempted during the rehearsal",
    )
    args = parser.parse_args(argv)

    comparison = rehearse(args.before, args.after, Path(args.output_dir), Path(args.markdown))
    counts = comparison["counts"]
    print(
        "keep-old-approval=%d re-approve=%d blocked=%d not-offered=%d"
        % (
            counts.get("keep-old-approval", 0),
            counts.get("re-approve", 0),
            counts.get("blocked", 0),
            counts.get("not-offered", 0),
        )
    )
    attempts = sum(
        item["connection_attempts"] for item in comparison["network"].values()
    )
    if args.check and attempts:
        print("network connection attempts during rehearsal: %d" % attempts, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
