#!/usr/bin/env python3
"""Turn the tracer JSONL files into a per-instance evidence report.

Reads every traces/run-*.jsonl plus the matching runs/<run>.exit and reporter
logs, correlates physical file opens, $ref evaluations, the two cache layers,
conditional branch decisions, and the exception that stopped validation.

The rule for "evaluated" is strictly observational:
  * a $ref is EVALUATED only when a validate-phase ref.eval.enter event exists;
  * a constraint file is READ only when a validate-phase open.ok / ref.read.ok
    event names it.
A file merely present on disk is listed as NOT EVALUATED.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import urllib.parse
from collections import Counter

LABROOT = os.path.dirname(os.path.abspath(__file__))
TRACE_DIR = os.path.join(LABROOT, "traces")
RUN_DIR = os.path.join(LABROOT, "runs")
RULES_DIR = os.path.join(LABROOT, "fixtures", "rules")
LABEL = {
    "alpha": "ALPHA-RULE-FILE",
    "beta": "BETA-RULE-FILE",
    "gamma": "GAMMA-RULE-FILE",
}


def load_rows(run_id: str) -> list[dict]:
    with open(os.path.join(TRACE_DIR, f"{run_id}.jsonl"), encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def disk_sha256(rel: str) -> str:
    with open(os.path.join(RULES_DIR, rel), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def uri_to_rel(uri: str) -> str:
    path = urllib.parse.urlparse(uri).path if uri.startswith("file://") else uri
    path = urllib.parse.unquote(path)
    return path.split("/rules/", 1)[1]


def ref_to_rel(ref: str) -> str:
    return ref.split("../rules/", 1)[1]


def analyze(run_id: str) -> dict:
    rows = load_rows(run_id)
    instances = []
    current = None
    for r in rows:
        if r["event"] == "phase.enter" and r.get("phase") == "get_validator":
            current = {
                "instance": os.path.basename(r["instance_file"]),
                "decisions": [],
                "branches": [],
                "ref_evals": [],
                "cache": [],
                "open_errors": [],
                "read_ok": [],
                "registry_errors": [],
                "ref_errors": [],
            }
            instances.append(current)
        if current is None or r.get("phase") != "validate":
            continue
        if r["event"] == "keyword.if.decision":
            current["decisions"].append(
                f"condition_valid={r['condition_valid']} -> {r['branch_selected']}"
            )
        elif r["event"] == "branch.enter":
            current["branches"].append("/".join(r["schema_path"]))
        elif r["event"] == "keyword.ref.enter":
            current["ref_evals"].append(r["ref"])
        elif r["event"] == "resourcecache.check":
            current["cache"].append(
                f"{uri_to_rel(r['uri'])}:{'HIT' if r['cache_hit'] else 'MISS'}"
            )
        elif r["event"] == "open.error":
            current["open_errors"].append(
                f"{r['path'].split('/rules/', 1)[1]} -> {r['error_type']} (errno {r['errno']})"
            )
        elif r["event"] == "ref.read.ok" and "/rules/" in r.get("path", ""):
            current["read_ok"].append(
                f"{r['path'].split('/rules/', 1)[1]} sha256={r['parsed_sha256'][:16]}"
            )
        elif r["event"] == "registry.retrieve.error":
            current["registry_errors"].append(
                f"{r['uri']} -> {r['error_type']} (cause {r['cause_type']})"
            )
        elif r["event"] == "ref.eval.error":
            current["ref_errors"].append(
                f"{r['ref']} -> {r['error_type']} (cause {r['cause_type']})"
            )

    abort = next((r for r in rows if r["event"] == "phase.abort"), None)
    ref_failure = next(
        (r for r in rows if r["phase"] == "validate" and r["event"] == "ref.eval.error"),
        None,
    )
    validate_evals = [
        r for r in rows if r["phase"] == "validate" and r["event"] == "ref.eval.enter"
    ]
    all_rule_opens = Counter()
    all_rule_errors = Counter()
    for r in rows:
        if r["phase"] != "validate":
            continue
        if r["event"] == "open.ok" and "/rules/" in r.get("path", ""):
            all_rule_opens[r["path"].split("/rules/", 1)[1]] += 1
        if r["event"] == "open.error" and "/rules/" in r.get("path", ""):
            all_rule_errors[r["path"].split("/rules/", 1)[1]] += 1

    evaluated_rels = {ref_to_rel(e["ref"]) for e in validate_evals}
    stderr_path = os.path.join(RUN_DIR, f"{run_id}.stderr.log")
    return {
        "run_id": run_id,
        "exit": read(os.path.join(RUN_DIR, f"{run_id}.exit")).strip(),
        "stdout": read(os.path.join(RUN_DIR, f"{run_id}.stdout.log")).strip(),
        "stderr": read(stderr_path).strip(),
        "instances": instances,
        "abort": abort,
        "ref_failure": ref_failure,
        "evaluated_rels": sorted(evaluated_rels),
        "rule_opens": dict(all_rule_opens),
        "rule_open_errors": dict(all_rule_errors),
        "validate_eval_count": len(validate_evals),
    }


RUN_TITLES = {
    "run-01-baseline": "Baseline: two alpha instances + one beta instance, one process",
    "run-02-rerun-cold": "Same command again: fresh process, cold caches",
    "run-03-normal-failure": "Normal validation failure (report shows rule location only)",
    "run-04-entered-ref-unreadable": "Entered beta reference made unreadable (chmod 000)",
    "run-05-unentered-ref-ignored": "Gamma unreadable on disk but never entered",
    "run-06a-gamma-readable": "Control: gamma branch entered with readable file",
    "run-06b-gamma-unreadable": "Control: gamma branch entered with unreadable file",
}


def main() -> None:
    run_ids = [
        os.path.basename(p)[: -len(".jsonl")]
        for p in sorted(glob.glob(os.path.join(TRACE_DIR, "run-*.jsonl")))
    ]
    lines = [
        "# check-jsonschema local `$ref` diagnostic evidence",
        "",
        "Generated from tracer JSONL by `summarize.py`. A reference counts as",
        "**evaluated** only when a `validate`-phase `ref.eval.enter` event exists;",
        "a constraint file counts as **read** only when a physical `open.ok` /",
        "`ref.read.ok` event names it. Presence on disk is not participation.",
        "",
        "## Reference rule files (same basename, different directories)",
        "",
        "| directory | embedded title | on-disk sha256 (first 16) |",
        "| --- | --- | --- |",
    ]
    for rel in ("alpha/constraint.json", "beta/constraint.json", "gamma/constraint.json"):
        profile = rel.split("/", 1)[0]
        lines.append(
            f"| `rules/{rel}` | {LABEL[profile]} | `{disk_sha256(rel)[:16]}` |"
        )

    for run_id in run_ids:
        info = analyze(run_id)
        lines += [
            "",
            f"## {run_id} — {RUN_TITLES.get(run_id, '')}",
            "",
            f"- process exit code: **{info['exit']}**",
            f"- validate-phase `$ref` evaluations: {info['validate_eval_count']}",
            f"- physical constraint opens: `{info['rule_opens']}`",
            f"- open failures: `{info['rule_open_errors']}`",
            f"- evaluated references (observational): `{info['evaluated_rels']}`",
        ]
        not_eval = [
            rel
            for rel in ("alpha/constraint.json", "beta/constraint.json", "gamma/constraint.json")
            if rel not in info["evaluated_rels"]
        ]
        lines.append(f"- references NOT evaluated (unentered branches): `{not_eval}`")
        if info["stdout"]:
            lines += ["- reporter stdout:", "  ```", *("  " + ln for ln in info["stdout"].splitlines()), "  ```"]
        if info["stderr"]:
            head = info["stderr"].splitlines()[:8]
            lines += ["- reporter stderr (head):", "  ```", *("  " + ln for ln in head), "  ```"]
        if info["ref_failure"] is not None:
            lines += [
                "- validation stopped during the instance-validation phase at "
                f"`$ref` `{info['ref_failure']['ref']}` with "
                f"`{info['ref_failure']['error_type']}` "
                f"(cause `{info['ref_failure']['cause_type']}`); "
                "check-jsonschema then raised `_Exit(1)` before reporting any result",
            ]
        elif info["abort"] is not None:
            lines += [
                "- non-zero exit after normal validation completed "
                f"(`{info['abort']['error_type']}: {info['abort']['error']}`); "
                "per-instance result was still reported",
            ]
        lines += ["", "| instance | branch decisions | `$ref` entered | ResourceCache | physical reads / errors |", "| --- | --- | --- | --- | --- |"]
        for inst in info["instances"]:
            refs = ", ".join(inst["ref_evals"]) or "—"
            lines.append(
                "| {instance} | {decisions} | {refs} | {cache} | reads={reads}; errors={errors} |".format(
                    instance=inst["instance"],
                    decisions="; ".join(inst["decisions"]) or "—",
                    refs=refs,
                    cache="; ".join(inst["cache"]) or "—",
                    reads="; ".join(inst["read_ok"]) or "—",
                    errors="; ".join(
                        inst["open_errors"] + inst["registry_errors"] + inst["ref_errors"]
                    ) or "none",
                )
            )
        if not info["instances"]:
            lines.append("| (validation aborted before any instance result) | | | | |")

    out = os.path.join(LABROOT, "report", "evidence.md")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
