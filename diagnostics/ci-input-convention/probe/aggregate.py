#!/usr/bin/env python3
"""Aggregate per-route CLI evidence and stage traces into one summary table.

Shape-only: this aggregator never reads or embeds instance source content.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def trace_row(trace: dict) -> dict:
    stages = trace.get("stages", {})
    fmt = stages.get("format_selection", {})
    parse = stages.get("parse", {})
    transform = stages.get("transform", {})
    validator = stages.get("validator_input", {})
    validation = stages.get("validation", {})
    changes = [
        f"{c.get('path')}:{c.get('change')}"
        + (f" {c.get('keys')}" if c.get("keys") else "")
        for c in transform.get("structural_changes", [])
    ]
    return {
        "route": trace.get("route"),
        "label": trace.get("label"),
        "source": trace.get("source"),
        "input_name": trace.get("input_name"),
        "content_sha256": trace.get("content_sha256", "")[:16],
        "options": trace.get("options"),
        "probe_overall": trace.get("overall"),
        "selected_parser": fmt.get("selected_parser_tag"),
        "selection_basis": fmt.get("selection_basis"),
        "raw_extract": fmt.get("raw_extract"),
        "parse_status": parse.get("status"),
        "parse_error_type": parse.get("error_type"),
        "transform_requested": transform.get("requested"),
        "transform_callback": transform.get("callback"),
        "transform_status": transform.get("status"),
        "shape_changed": transform.get("shape_changed"),
        "reshape": changes,
        "validator_shape_fingerprint": validator.get("fingerprint"),
        "validation_status": validation.get("status"),
        "validation_best_deep": validation.get("best_deep_match"),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    ev = Path(args.evidence)

    traces = {}
    for path in sorted((ev / "traces").glob("*.json")):
        trace = load_json(path)
        if trace:
            traces[path.stem] = trace_row(trace)

    rows = []
    cli_ids = sorted({p.name[4:-5] for p in ev.glob("cli-*.json")})
    for cid in cli_ids:
        cli_json = load_json(ev / f"cli-{cid}.json")
        exit_file = ev / f"cli-{cid}.exit"
        cli_exit = exit_file.read_text().strip() if exit_file.exists() else None
        row = {
            "cli_id": cid,
            "cli_exit": (
                int(cli_exit)
                if cli_exit is not None and cli_exit.isdigit()
                else cli_exit
            ),
            "cli_status": (
                (cli_json or {}).get("status") if cli_json else "non-json-output"
            ),
            "cli_parse_errors": len((cli_json or {}).get("parse_errors", []) or []),
            "cli_validation_errors": len((cli_json or {}).get("errors", []) or []),
            "cli_argv": (
                (ev / f"cli-{cid}.argv")
                .read_text(encoding="utf-8", errors="replace")
                .strip()
                if (ev / f"cli-{cid}.argv").exists()
                else None
            ),
        }
        if cid in traces:
            row["trace"] = traces[cid]
        rows.append(row)

    summary = {"routes": rows, "traces": list(traces.values())}
    Path(args.out).write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    headers = [
        ("cli_id", "route"),
        ("cli_exit", "exit"),
        ("cli_status", "cli"),
        ("cli_parse_errors", "parseErr"),
        ("cli_validation_errors", "valErr"),
        ("probe_overall", "probe"),
        ("selected_parser", "parser"),
        ("selection_basis", "basis"),
        ("transform_requested", "transform"),
        ("shape_changed", "reshaped"),
        ("validation_status", "validate"),
    ]
    table = ["\t".join(h[1] for h in headers)]
    for row in rows:
        tr = row.get("trace") or {}
        values = {
            "cli_id": row["cli_id"],
            "cli_exit": row["cli_exit"],
            "cli_status": row["cli_status"],
            "cli_parse_errors": row["cli_parse_errors"],
            "cli_validation_errors": row["cli_validation_errors"],
            "probe_overall": tr.get("probe_overall", "-"),
            "selected_parser": tr.get("selected_parser", "-"),
            "selection_basis": tr.get("selection_basis", "-"),
            "transform_requested": tr.get("transform_requested", "-"),
            "shape_changed": tr.get("shape_changed", "-"),
            "validation_status": tr.get("validation_status", "-"),
        }
        table.append("\t".join(str(values[k]) for k, _ in headers))
    table_text = "\n".join(table)
    (ev / "summary.tsv").write_text(table_text + "\n", encoding="utf-8")
    print(table_text)
    print(f"\nwrote {args.out} and {ev/'summary.tsv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
