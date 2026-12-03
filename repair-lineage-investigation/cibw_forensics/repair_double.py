#!/usr/bin/env python3
"""Action-recording repair double for the cibuildwheel repair-stage investigation.

This stand-in plays the role of ``CIBW_REPAIR_WHEEL_COMMAND`` (real defaults:
``auditwheel repair -w {dest_dir} {wheel}`` on Linux and
``delocate-wheel ... -w {dest_dir} -v {wheel}`` on macOS).  It does **not**
implement any real wheel repair; it only:

1. records the invocation (argv, cwd, curated environment, call id);
2. hashes and inspects the wheel actually handed to it (the ``{wheel}`` arg);
3. performs the scripted scenario action (rename-retag, or emit candidates);
4. records every filesystem action with before/after content digests.

It only writes inside ``{dest_dir}`` — exactly like the real repair tools.
The final selection and move into the output directory is performed by the
orchestrator, mirroring cibuildwheel itself.

The log is one JSON object per invocation (JSONL).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cibw_forensics.evidence import (  # noqa: E402
    SCHEMA_CALL,
    append_jsonl,
    now_iso,
    sha256_file,
)
from cibw_forensics.wheel_factory import (  # noqa: E402
    DIST_NAME,
    DIST_VERSION,
    PY_TAG,
    ABI_TAG,
    RENAMED_PLATFORM_TAG,
    retag_wheel,
    wheel_filename,
    wheel_summary,
)

ENV_PREFIXES = ("CIBW_", "REPAIR_DOUBLE_")
ENV_KEYS = ("CIBUILDWHEEL_BUILD_IDENTIFIER", "MACOSX_DEPLOYMENT_TARGET", "_PYTHON_HOST_PLATFORM")


def curated_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        if key in ENV_KEYS or key.startswith(ENV_PREFIXES):
            env[key] = value
    return dict(sorted(env.items()))


def _action(seq: int, kind: str, **fields: Any) -> dict[str, Any]:
    record: dict[str, Any] = {"seq": seq, "kind": kind, "at_utc": now_iso()}
    record.update(fields)
    return record


def run_rename_mode(
    wheel: Path, dest_dir: Path, call_id: str, input_sha: str, actions: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    output_name = wheel_filename(DIST_NAME, DIST_VERSION, PY_TAG, ABI_TAG, RENAMED_PLATFORM_TAG)
    output_path = dest_dir / output_name
    result = retag_wheel(
        wheel,
        output_path,
        new_platform_tag=RENAMED_PLATFORM_TAG,
        provenance={
            "tool": "record-only-repair-double",
            "scenario": "normal-rename-repair",
            "call_id": call_id,
            "parent_input_sha256": input_sha,
            "transform": "rewrite WHEEL Tag linux_x86_64 -> manylinux_2_17_x86_64 and reseal RECORD",
        },
    )
    actions.append(
        _action(
            len(actions) + 1,
            "repair_retag_rename",
            src=str(wheel.resolve()),
            dst=str(output_path.resolve()),
            src_sha256=result.source_sha256,
            dst_sha256=result.destination_sha256,
            src_basename=wheel.name,
            dst_basename=output_path.name,
            tag_before=result.tag_before,
            tag_after=result.tag_after,
            added_members=list(result.added_members),
            rewritten_members=list(result.rewritten_members),
            lineage="input(sha256=%s) -> repaired(sha256=%s)" % (input_sha[:16], result.destination_sha256[:16]),
        )
    )
    return [
        {
            "role": "repaired-wheel",
            "basename": output_path.name,
            "path": str(output_path.resolve()),
            "sha256": result.destination_sha256,
            "derived_from_sha256": input_sha,
            "tag": result.tag_after,
        }
    ]


CANDIDATE_PLAN = (
    ("manylinux_2_17_x86_64", "C1", "review-group-a", "same-basename-as-rename-case-release"),
    ("manylinux_2_28_x86_64", "C2", "review-group-b", "newer-manylinux-tag-candidate"),
    ("musllinux_1_2_x86_64", "C3", "review-group-c", "musllinux-tag-candidate"),
)


def run_candidates_mode(
    wheel: Path, dest_dir: Path, call_id: str, case_id: str, input_sha: str,
    actions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    outputs: list[dict[str, Any]] = []
    diagnostics_lines = [
        "record-only repair double — candidate batch (no selection performed)",
        f"call_id: {call_id}",
        f"case_id: {case_id}",
        f"input wheel: {wheel.name}",
        f"input sha256: {input_sha}",
        f"generated_at_utc: {now_iso()}",
        "",
        "candidates:",
    ]
    for platform_tag, candidate_id, group, note in CANDIDATE_PLAN:
        output_name = wheel_filename(DIST_NAME, DIST_VERSION, PY_TAG, ABI_TAG, platform_tag)
        output_path = dest_dir / output_name
        result = retag_wheel(
            wheel,
            output_path,
            new_platform_tag=platform_tag,
            candidate_marker={
                "candidate_id": candidate_id,
                "review_group": group,
                "note": note,
                "call_id": call_id,
                "parent_input_sha256": input_sha,
            },
        )
        actions.append(
            _action(
                len(actions) + 1,
                "repair_emit_candidate",
                candidate_id=candidate_id,
                src=str(wheel.resolve()),
                dst=str(output_path.resolve()),
                src_sha256=result.source_sha256,
                dst_sha256=result.destination_sha256,
                src_basename=wheel.name,
                dst_basename=output_path.name,
                tag_before=result.tag_before,
                tag_after=result.tag_after,
                added_members=list(result.added_members),
                lineage="input(sha256=%s) -> candidate %s(sha256=%s)"
                % (input_sha[:16], candidate_id, result.destination_sha256[:16]),
            )
        )
        outputs.append(
            {
                "role": "candidate-wheel",
                "candidate_id": candidate_id,
                "review_group": group,
                "basename": output_path.name,
                "path": str(output_path.resolve()),
                "sha256": result.destination_sha256,
                "derived_from_sha256": input_sha,
                "tag": result.tag_after,
                "note": note,
            }
        )
        diagnostics_lines.append(
            f"  - {candidate_id} {output_name} sha256={result.destination_sha256} group={group}"
        )

    diagnostics_path = dest_dir / "repair-diagnostics.txt"
    diagnostics_path.write_text("\n".join(diagnostics_lines) + "\n", encoding="utf-8")
    actions.append(
        _action(
            len(actions) + 1,
            "write_diagnostics",
            dst=str(diagnostics_path.resolve()),
            dst_sha256=sha256_file(diagnostics_path),
            dst_basename=diagnostics_path.name,
        )
    )
    return outputs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Action-recording cibuildwheel repair double")
    parser.add_argument("wheel", help="The wheel handed to the repair step ({wheel})")
    parser.add_argument("-w", "--dest-dir", required=True, help="Repair output directory ({dest_dir})")
    parser.add_argument("--mode", required=True, choices=("rename", "candidates"))
    parser.add_argument("--calls-log", required=True, help="JSONL call log path")
    parser.add_argument("--call-id", required=True)
    parser.add_argument("--case-id", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    wheel = Path(args.wheel)
    dest_dir = Path(args.dest_dir)
    calls_log = Path(args.calls_log)
    started = now_iso()

    if not wheel.is_file():
        print(f"repair double: input wheel not found: {wheel}", file=sys.stderr)
        return 2

    input_summary = wheel_summary(wheel)
    input_sha = input_summary["sha256"]
    actions: list[dict[str, Any]] = []

    if args.mode == "rename":
        outputs = run_rename_mode(wheel, dest_dir, args.call_id, input_sha, actions)
    else:
        outputs = run_candidates_mode(
            wheel, dest_dir, args.call_id, args.case_id, input_sha, actions
        )

    record = {
        "schema": SCHEMA_CALL,
        "call_id": args.call_id,
        "case_id": args.case_id,
        "mode": args.mode,
        "started_at_utc": started,
        "finished_at_utc": now_iso(),
        "argv": [sys.executable, str(Path(__file__).resolve()), *sys.argv[1:]],
        "cwd": str(Path.cwd()),
        "env_subset": curated_env(),
        "input": {
            "path": str(wheel.resolve()),
            "basename": wheel.name,
            "sha256": input_sha,
            "size": input_summary["size"],
            "wheel_tag": input_summary.get("wheel_tag"),
            "zip_members": input_summary.get("zip_members"),
            "zip_integrity": input_summary.get("zip_integrity"),
        },
        "actions": actions,
        "outputs": outputs,
        "candidates_created": len(outputs),
        "selection_performed_by_double": False,
        "note": "The double only writes candidates into dest_dir; cibuildwheel selects and moves.",
    }
    append_jsonl(calls_log, record)

    print(
        f"[repair-double:{args.mode}] call={args.call_id} input={wheel.name} "
        f"input_sha256={input_sha[:16]} outputs={len(outputs)} log={calls_log}"
    )
    for output in outputs:
        print(f"  -> {output['basename']} sha256={output['sha256'][:16]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
