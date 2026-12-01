"""Command line interface for the offline license-approval review prototype.

Subcommands:
  review    Review one batch manifest (or a single metadata file) -> JSON + Markdown
  drill     Run the three-fixture drill in both orders and write the comparison
  trace     Print line-annotated raw headers with packaging routing for an artifact
  selftest  Run the built-in checks
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from ._bootstrap import PROTOTYPE_DIR, ensure_packaging_on_path

ensure_packaging_on_path()

from .drill import compare_batches  # noqa: E402
from .engine import (  # noqa: E402
    ReviewError,
    load_manifest,
    load_ticket,
    review_artifact,
    review_batch,
)
from .render import (  # noqa: E402
    render_console_summary,
    render_drill_comparison,
    render_markdown,
    render_raw_trace,
)
from .selftest import main as selftest_main  # noqa: E402

DEFAULT_TICKET = PROTOTYPE_DIR / "fixtures" / "approval_ticket.json"
DEFAULT_BATCH_A = PROTOTYPE_DIR / "fixtures" / "batches" / "order_original.json"
DEFAULT_BATCH_B = PROTOTYPE_DIR / "fixtures" / "batches" / "order_swapped.json"
DEFAULT_OUTPUT = PROTOTYPE_DIR / "output"


def _write_report(output_dir: Path, name: str, batch) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{name}.json"
    md_path = output_dir / f"{name}.md"
    json_path.write_text(
        json.dumps(batch.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_markdown(batch), encoding="utf-8")
    return json_path, md_path


def _cmd_review(args: argparse.Namespace) -> int:
    ticket = load_ticket(args.ticket or DEFAULT_TICKET)

    if args.manifest:
        manifest = load_manifest(args.manifest)
        batch = review_batch(manifest, ticket)
        name = args.name or Path(args.manifest).stem
    else:
        if not args.file:
            raise ReviewError("review requires --manifest or --file")
        metadata_path = Path(args.file).resolve()
        if not metadata_path.exists():
            raise ReviewError(f"metadata file not found: {metadata_path}")
        artifact_id = args.artifact_id or metadata_path.stem
        is_archive = metadata_path.name.lower().endswith(
            (".whl", ".zip", ".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz")
        )
        if is_archive:
            artifact_spec = {
                "id": artifact_id,
                "archive_path": str(metadata_path),
                "metadata_member": args.member,
                "kind": args.kind if args.kind != "local-metadata" else (
                    "wheel" if metadata_path.name.lower().endswith((".whl", ".zip")) else "sdist"
                ),
                "note": "Single-artifact archive review.",
            }
        else:
            artifact_spec = {
                "id": artifact_id,
                "path": str(metadata_path),
                "kind": args.kind or "local-metadata",
                "note": "Single-file ad-hoc review.",
            }
        manifest = {"batch_id": args.name or f"single-{artifact_id}", "artifacts": [artifact_spec]}
        batch = review_batch(manifest, ticket)
        name = args.name or f"single-{artifact_id}"

    output_dir = Path(args.out) if args.out else DEFAULT_OUTPUT
    json_path, md_path = _write_report(output_dir, name, batch)

    print(render_console_summary(batch))
    print()
    print(f"JSON report : {json_path}")
    print(f"Markdown    : {md_path}")

    if args.strict and any(
        review.verdict != "reuse_approved" for review in batch.artifacts.values()
    ):
        print("\n--strict: one or more artifacts require manual review; exiting 2.")
        return 2
    return 0


def _cmd_drill(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve() if args.root else PROTOTYPE_DIR
    ticket = load_ticket(root / "fixtures" / "approval_ticket.json")
    manifest_a = load_manifest(root / "fixtures" / "batches" / "order_original.json")
    manifest_b = load_manifest(root / "fixtures" / "batches" / "order_swapped.json")

    batch_a = review_batch(manifest_a, ticket)
    batch_b = review_batch(manifest_b, ticket)
    comparison = compare_batches(batch_a, batch_b)

    output_dir = Path(args.out) if args.out else root / "output"
    json_a, md_a = _write_report(output_dir, "order_original", batch_a)
    json_b, md_b = _write_report(output_dir, "order_swapped", batch_b)

    comparison_json = output_dir / "drill_comparison.json"
    comparison_md = output_dir / "drill_comparison.md"
    comparison_json.write_text(
        json.dumps(comparison, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    comparison_md.write_text(
        render_drill_comparison(batch_a, batch_b, comparison), encoding="utf-8"
    )

    print("=" * 78)
    print("DRILL RUN 1 - original order")
    print("=" * 78)
    print(render_console_summary(batch_a))
    print()
    print("=" * 78)
    print("DRILL RUN 2 - wheel/sdist order swapped")
    print("=" * 78)
    print(render_console_summary(batch_b))
    print()
    print("=" * 78)
    print("ORDER INVARIANT:", "PASS" if comparison["order_invariant_pass"] else "FAIL")
    for item in comparison["per_artifact"]:
        print(
            f"  - {item['artifact_id']}: {item['verdict_original']} -> "
            f"{item['verdict_swapped']} "
            f"(verdict_equal={item['verdict_equal']}, "
            f"findings_equal={item['findings_equal']})"
        )
    print()
    print(f"Reports:\n  {md_a}\n  {md_b}\n  {comparison_md}\n  {comparison_json}")

    return 0 if comparison["order_invariant_pass"] else 1


def _cmd_trace(args: argparse.Namespace) -> int:
    ticket = load_ticket(args.ticket or DEFAULT_TICKET)
    manifest = load_manifest(args.manifest)
    spec = next(
        (artifact for artifact in manifest["artifacts"] if artifact["id"] == args.artifact_id),
        None,
    )
    if spec is None:
        raise ReviewError(
            f"artifact {args.artifact_id!r} not found in manifest {args.manifest}"
        )
    review = review_artifact(spec, ticket, base_dir=manifest.get("_base_dir"))
    header_filter = None
    if args.header:
        header_filter = {name.strip().lower() for name in args.header.split(",") if name.strip()}
    print(render_raw_trace(review, header_filter=header_filter))
    return 0


def _cmd_selftest(_args: argparse.Namespace) -> int:
    return selftest_main()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="license_review",
        description="Offline prototype: correlate license metadata headers, "
        "packaging validation and prior approval reuse decisions.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    review_parser = subparsers.add_parser("review", help="Review a manifest or single file")
    review_parser.add_argument("--manifest", help="Batch manifest JSON")
    review_parser.add_argument("--file", help="Single metadata file (METADATA/PKG-INFO)")
    review_parser.add_argument("--ticket", help="Prior approval ticket JSON")
    review_parser.add_argument("--artifact-id", help="Artifact id for --file mode")
    review_parser.add_argument("--kind", default="local-metadata", help="Artifact kind for --file mode")
    review_parser.add_argument(
        "--member",
        help="Metadata member path inside a --file wheel/sdist archive (auto-detected if omitted)",
    )
    review_parser.add_argument("--name", help="Output report base name")
    review_parser.add_argument("--out", help="Output directory (default: prototype/output)")
    review_parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 2 if any artifact verdict is not reuse_approved",
    )
    review_parser.set_defaults(func=_cmd_review)

    drill_parser = subparsers.add_parser("drill", help="Run the two-order three-fixture drill")
    drill_parser.add_argument("--root", help="Prototype root directory")
    drill_parser.add_argument("--out", help="Output directory")
    drill_parser.set_defaults(func=_cmd_drill)

    trace_parser = subparsers.add_parser(
        "trace", help="Print line-annotated raw headers with packaging routing"
    )
    trace_parser.add_argument("--manifest", required=True, help="Batch manifest JSON")
    trace_parser.add_argument("--artifact-id", required=True, help="Artifact id")
    trace_parser.add_argument("--header", help="Comma-separated header names to filter")
    trace_parser.add_argument("--ticket", help="Approval ticket JSON")
    trace_parser.set_defaults(func=_cmd_trace)

    selftest_parser = subparsers.add_parser("selftest", help="Run built-in checks")
    selftest_parser.set_defaults(func=_cmd_selftest)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ReviewError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
