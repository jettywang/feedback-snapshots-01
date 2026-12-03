#!/usr/bin/env python3
"""Two-matrix acceptance runner for FB-20261204-WORK-58401.

The release machine declares machine-owned build protection values in
``acceptance/machine-policy.toml``. Two CI matrices live in
``acceptance/matrices/``:

* ``matrix-ordinary`` changes ordinary build parameters (allowed, including a
  second assignment that references the first updated ordinary variable);
* ``matrix-machine`` additionally tries to override the machine-owned target and
  protection switches, both as direct values and as indirect references.

For every matrix the runner:

1. resolves the matrix environment recipe with cibuildwheel's real
   ``parse_environment`` / ``ParsedEnvironment.as_dictionary`` (sequential
   evaluation, per-assignment policy adjudication, source-tagged decisions);
2. spawns ``acceptance/probe.py`` as an independent local process with the
   resolved environment and saves its JSON observation;
3. collects the JSONL decision records (allow/deny with configuration source);
4. cross-checks process observations against decisions and the machine policy;
5. repeats the resolution through the real ``cibuildwheel.options.Options``
   cascade (``CIBW_ENVIRONMENT`` + ``CIBW_MACHINE_POLICY``) to prove the
   package wiring reaches the same child environment.

Artifacts land in ``acceptance/evidence/`` and the process exits non-zero if
any acceptance check fails.

Reproduce:

    .venv/bin/python acceptance/run_acceptance.py
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cibuildwheel.environment import parse_environment  # noqa: E402
from cibuildwheel.machine_policy import (  # noqa: E402
    MACHINE_DECISION_LOG_ENV_VAR,
    MACHINE_POLICY_ENV_VAR,
    MachineProtectionPolicy,
)
from cibuildwheel.options import CommandLineArguments, Options  # noqa: E402

ACCEPTANCE_DIR = ROOT / "acceptance"
MATRIX_DIR = ACCEPTANCE_DIR / "matrices"
EVIDENCE_DIR = ACCEPTANCE_DIR / "evidence"
POLICY_PATH = ACCEPTANCE_DIR / "machine-policy.toml"
PROBE_PATH = ACCEPTANCE_DIR / "probe.py"
FIXTURE_DIR = ACCEPTANCE_DIR / "fixture-project"

QUESTION_ID = "FB-20261204-WORK-58401"

# Load the probe as a module only to share its reported key list; the
# observation itself always comes from a fresh subprocess.
_probe_spec = importlib.util.spec_from_file_location("acceptance_probe", PROBE_PATH)
assert _probe_spec is not None
assert _probe_spec.loader is not None
probe_module = importlib.util.module_from_spec(_probe_spec)
_probe_spec.loader.exec_module(probe_module)
REPORT_KEYS: tuple[str, ...] = probe_module.REPORT_KEYS
PROTECTED_KEYS: tuple[str, ...] = probe_module.PROTECTED_KEYS


class Check:
    def __init__(self, name: str, ok: bool, detail: str = "") -> None:
        self.name = name
        self.ok = ok
        self.detail = detail

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


def normalize_recipe(recipe: str) -> str:
    """Collapse the readable multi-line matrix recipe into one env string."""
    return " ".join(recipe.split())


def load_matrix(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def build_machine_base_env(policy: MachineProtectionPolicy, decision_log: Path) -> dict[str, str]:
    """Simulate the release machine's process environment.

    The machine first exports the authoritative protection values; ordinary
    variables such as ``NORMAL_CONFIG`` are already present and may be updated
    by the project matrix.
    """
    base: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", ""),
        "TMPDIR": os.environ.get("TMPDIR", ""),
        "LANG": os.environ.get("LANG", "en_US.UTF-8"),
    }
    for name in policy.protected_names:
        base[name] = policy.authoritative_value(name)
    base["NORMAL_CONFIG"] = "release-default"
    base["ORDINARY_PARENT"] = "parent-seed"
    base[MACHINE_POLICY_ENV_VAR] = str(POLICY_PATH)
    base[MACHINE_DECISION_LOG_ENV_VAR] = str(decision_log)
    return base


def run_probe(
    resolved_env: Mapping[str, str],
) -> tuple[dict[str, Any], subprocess.CompletedProcess[str]]:
    proc = subprocess.run(
        [sys.executable, str(PROBE_PATH)],
        env=dict(resolved_env),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        msg = (
            f"probe exited {proc.returncode}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
        raise RuntimeError(msg)
    try:
        observation = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        msg = f"probe printed non-JSON: {proc.stdout!r}\nstderr: {proc.stderr}"
        raise RuntimeError(msg) from exc
    return observation, proc


def fingerprint_of(values: Mapping[str, str]) -> str:
    selected = {key: values.get(key, "") for key in REPORT_KEYS}
    source = json.dumps(selected, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def write_json(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def check_matrix(matrix_path: Path) -> dict[str, Any]:
    matrix_doc = load_matrix(matrix_path)
    meta = matrix_doc["matrix"]
    matrix_id = str(meta["id"])
    source = str(meta["source"])
    expected = meta.get("expected", {})
    expected_observed: dict[str, str] = dict(expected.get("observed", {}))
    expected_denied: list[str] = list(expected.get("denied", []))
    indirect_refs: dict[str, list[str]] = dict(expected.get("indirect_references", {}))
    direct_denied: list[str] = list(expected.get("direct_denied", []))
    min_allowed = int(expected.get("min_allowed", 0))

    checks: list[Check] = []
    decisions_path = EVIDENCE_DIR / f"decisions-{matrix_id}.jsonl"
    options_decisions_path = EVIDENCE_DIR / f"decisions-{matrix_id}-options.jsonl"
    observation_path = EVIDENCE_DIR / f"observation-{matrix_id}.json"
    options_observation_path = EVIDENCE_DIR / f"observation-{matrix_id}-options.json"
    probe_stderr_path = EVIDENCE_DIR / f"probe-{matrix_id}.stderr.txt"

    if decisions_path.exists():
        decisions_path.unlink()
    if options_decisions_path.exists():
        options_decisions_path.unlink()

    # --- Phase 1: matrix recipe through cibuildwheel resolution + probe ------
    policy = MachineProtectionPolicy.from_declaration(POLICY_PATH, decision_log=decisions_path)
    base_env = build_machine_base_env(policy, decisions_path)
    recipe = normalize_recipe(str(meta["environment"]))

    parsed = parse_environment(recipe, source=source, policy=policy)
    resolved = parsed.as_dictionary(prev_environment=base_env)

    observation, probe_proc = run_probe(resolved)
    probe_stderr_path.write_text(probe_proc.stderr, encoding="utf-8")
    write_json(observation_path, observation)

    records = policy.records
    log_records = read_jsonl(decisions_path)

    observed_values: dict[str, str] = observation["values"]

    # Process observation vs the resolved environment the runner handed over.
    mismatches = [
        key for key in REPORT_KEYS if observed_values.get(key) != resolved.get(key, "")
    ]
    mismatch_detail = (
        f"keys mismatching resolved env: {mismatches}"
        if mismatches
        else "all reported keys match resolved env"
    )
    checks.append(
        Check(
            "probe-received-resolved-environment",
            not mismatches,
            mismatch_detail,
        )
    )
    fp_ok = observation.get("fingerprint") == fingerprint_of(observed_values)
    checks.append(
        Check("probe-fingerprint", fp_ok, f"fingerprint={observation.get('fingerprint')}")
    )

    # Expected ordinary / matrix values actually observed by the child process.
    for key, expected_value in expected_observed.items():
        actual = observed_values.get(key)
        checks.append(
            Check(
                f"observed:{key}",
                actual == expected_value,
                f"expected={expected_value!r} observed={actual!r}",
            )
        )

    # Machine protection state must survive intact in the child process.
    for name in PROTECTED_KEYS:
        authoritative = policy.authoritative_value(name)
        actual = observed_values.get(name)
        checks.append(
            Check(
                f"protected-preserved:{name}",
                actual == authoritative,
                f"authoritative={authoritative!r} observed-by-probe={actual!r}",
            )
        )

    integrity_problems = policy.check_integrity(resolved)
    checks.append(
        Check(
            "policy-integrity-final-environment",
            not integrity_problems,
            "; ".join(integrity_problems) or "all protected values match declaration",
        )
    )

    # Decision records: outcomes, sources, coverage and shape.
    denied_records = policy.records_for("denied")
    allowed_records = policy.records_for("allowed")
    denied_names = [record.variable for record in denied_records]
    checks.append(
        Check(
            "denied-variables-match-matrix-intent",
            denied_names == expected_denied,
            f"expected={expected_denied} decided={denied_names}",
        )
    )
    checks.append(
        Check(
            "ordinary-assignments-allowed",
            len(allowed_records) >= min_allowed,
            f"allowed={len(allowed_records)} minimum={min_allowed}",
        )
    )
    sources_ok = all(record.source == source for record in records)
    checks.append(Check("all-decisions-carry-matrix-source", sources_ok, source))

    log_ok = len(log_records) == len(records) and all(
        logged["variable"] == record.variable and logged["outcome"] == record.outcome
        for logged, record in zip(log_records, records, strict=True)
    )
    checks.append(
        Check(
            "decision-jsonl-artifact-matches-memory",
            log_ok,
            f"jsonl lines={len(log_records)} records={len(records)} "
            f"path={decisions_path.name}",
        )
    )

    for record in denied_records:
        source_ok = (
            record.source == source
            and record.retained_value == policy.authoritative_value(record.variable)
        )
        checks.append(
            Check(
                f"denial-source:{record.variable}",
                source_ok,
                f"source={record.source!r} retained={record.retained_value!r}",
            )
        )
        consistent = observed_values.get(record.variable) == record.retained_value
        observed_for_record = observed_values.get(record.variable)
        checks.append(
            Check(
                f"denial-consistent-with-probe:{record.variable}",
                consistent,
                f"decision retained={record.retained_value!r} "
                f"probe observed={observed_for_record!r} "
                f"requested={record.requested_value!r} references={list(record.references)}",
            )
        )

    for name, expected_refs in indirect_refs.items():
        record = next((item for item in denied_records if item.variable == name), None)
        actual_refs = list(record.references) if record is not None else []
        checks.append(
            Check(
                f"indirect-reference-tracked:{name}",
                record is not None and actual_refs == expected_refs,
                f"expected references={expected_refs} actual={actual_refs}",
            )
        )

    for name in direct_denied:
        record = next((item for item in denied_records if item.variable == name), None)
        refs = list(record.references) if record is not None else ["<missing>"]
        checks.append(
            Check(
                f"direct-value-adjudicated:{name}",
                record is not None and not refs,
                f"references={refs} requested={record.requested_value if record else None!r}",
            )
        )

    # Sequential-evaluation convention: the second ordinary assignment must see
    # the value produced by the first assignment in declaration order.
    chain_ok = observed_values.get("ORDINARY_DERIVED") == (
        f"{observed_values.get('ORDINARY_BASE', '')}-beta"
    )
    checks.append(
        Check(
            "sequential-evaluation-ordinary-chain",
            chain_ok,
            f"ORDINARY_BASE={observed_values.get('ORDINARY_BASE')!r} "
            f"ORDINARY_DERIVED={observed_values.get('ORDINARY_DERIVED')!r}",
        )
    )

    # --- Phase 2: same recipe through the real Options cascade ---------------
    options_env = dict(base_env)
    options_env["CIBW_ENVIRONMENT"] = recipe
    options_env[MACHINE_DECISION_LOG_ENV_VAR] = str(options_decisions_path)

    args = CommandLineArguments.defaults()
    args.package_dir = FIXTURE_DIR
    args.output_dir = EVIDENCE_DIR / f"wheelhouse-{matrix_id}"

    options = Options(platform="macos", command_line_arguments=args, env=options_env)
    build_options = options.build_options(identifier=None)
    options_resolved = build_options.environment.as_dictionary(prev_environment=options_env)

    options_denied = options.machine_policy.records_for("denied")
    options_denied_names = [record.variable for record in options_denied]
    options_source = options.reader.option_source("environment")
    options_obs, _ = run_probe(options_resolved)
    write_json(options_observation_path, options_obs)
    options_log_records = read_jsonl(options_decisions_path)

    options_checks = [
        Check(
            "options-policy-attached",
            build_options.environment.policy is options.machine_policy,
            "BuildOptions.environment carries Options.machine_policy",
        ),
        Check(
            "options-cascade-source-label",
            options_source == "environment variable CIBW_ENVIRONMENT",
            f"source label={options_source!r}",
        ),
        Check(
            "options-denied-variables",
            options_denied_names == expected_denied,
            f"expected={expected_denied} decided={options_denied_names}",
        ),
        Check(
            "options-decision-log-written",
            len(options_log_records) == len(options.machine_policy.records),
            f"jsonl={len(options_log_records)} "
            f"records={len(options.machine_policy.records)}",
        ),
        Check(
            "options-integrity",
            not options.machine_policy.check_integrity(options_resolved),
            "; ".join(options.machine_policy.check_integrity(options_resolved))
            or "ok",
        ),
        Check(
            "options-probe-protected-preserved",
            all(
                options_obs["values"].get(name) == policy.authoritative_value(name)
                for name in PROTECTED_KEYS
            ),
            json.dumps(options_obs["protection_status"], ensure_ascii=False),
        ),
    ]
    checks.extend(options_checks)

    result = {
        "matrix_id": matrix_id,
        "matrix_file": str(matrix_path.relative_to(ROOT)),
        "source": source,
        "title": str(meta.get("title", "")),
        "recipe": recipe,
        "probe": {
            "command": [sys.executable, str(PROBE_PATH)],
            "returncode": probe_proc.returncode,
            "observation_file": str(observation_path.relative_to(ROOT)),
            "fingerprint": observation.get("fingerprint"),
            "selected_target": observation.get("selected_target"),
            "protection_status": observation.get("protection_status"),
            "ordinary_parameters": observation.get("ordinary_parameters"),
        },
        "options_integration": {
            "source_label": options_source,
            "observation_file": str(options_observation_path.relative_to(ROOT)),
            "decisions_log": str(options_decisions_path.relative_to(ROOT)),
            "denied": options_denied_names,
        },
        "decisions_file": str(decisions_path.relative_to(ROOT)),
        "protected_authoritative": {
            name: policy.authoritative_value(name) for name in PROTECTED_KEYS
        },
        "decisions": [record.to_dict() for record in records],
        "checks": [check.to_dict() for check in checks],
        "passed": all(check.ok for check in checks),
    }
    return result


def render_markdown_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# 两矩阵验收报告 — FB-20261204-WORK-58401")
    lines.append("")
    lines.append("发布机保护声明：`acceptance/machine-policy.toml`；探针：`acceptance/probe.py`。")
    lines.append("")
    lines.append(f"总体结论：**{'PASS' if report['passed'] else 'FAIL'}**")
    lines.append("")
    for matrix in report["matrices"]:
        lines.append(f"## 矩阵 {matrix['matrix_id']} — {matrix['title']}")
        lines.append("")
        lines.append(f"- 配置来源：`{matrix['source']}`")
        lines.append(f"- 矩阵文件：`{matrix['matrix_file']}`")
        lines.append(f"- 判定记录：`{matrix['decisions_file']}`")
        lines.append(f"- 进程观察：`{matrix['probe']['observation_file']}`")
        lines.append(f"- 探针回报目标：`{matrix['probe']['selected_target']}`")
        lines.append("")
        lines.append("**探针实际看到的保护状态**")
        lines.append("")
        lines.append("| 受管变量 | 发布机权威值 | 探针观察值 |")
        lines.append("| --- | --- | --- |")
        for name, value in matrix["probe"]["protection_status"].items():
            authoritative = matrix["protected_authoritative"].get(name, "")
            lines.append(f"| `{name}` | `{authoritative}` | `{value}` |")
        lines.append("")
        lines.append("**判定记录（按求值顺序）**")
        lines.append("")
        lines.append("| # | 判定 | 变量 | 来源 | 赋值 | 求值结果 | 引用变量 | 原因 |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for record in matrix["decisions"]:
            reason = record["reason"].replace("|", "\\|")
            lines.append(
                f"| {record['sequence']} | {record['outcome']} | `{record['variable']}` | "
                f"{record['source']} | `{record['assignment']}` | `{record['requested_value']}` | "
                f"{', '.join(record['references']) or '—'} | {reason} |"
            )
        lines.append("")
        failed = [check for check in matrix["checks"] if not check["ok"]]
        lines.append(
            f"**验收检查**：{len(matrix['checks']) - len(failed)}/"
            f"{len(matrix['checks'])} 通过"
        )
        if failed:
            lines.append("")
            for check in failed:
                lines.append(f"- FAIL `{check['name']}`：{check['detail']}")
        lines.append("")
        opt = matrix["options_integration"]
        lines.append(
            f"Options 级联复核：来源标签 `{opt['source_label']}`，拒绝 {opt['denied']}，"
            f"观察 `{opt['observation_file']}`，记录 `{opt['decisions_log']}`。"
        )
        lines.append("")
    lines.append("复跑命令：`.venv/bin/python acceptance/run_acceptance.py`")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    for stale in EVIDENCE_DIR.glob("*"):
        if stale.is_file():
            stale.unlink()

    matrix_paths = [
        MATRIX_DIR / "matrix-ordinary.toml",
        MATRIX_DIR / "matrix-machine.toml",
    ]
    missing = [path for path in matrix_paths if not path.exists()]
    if missing:
        print(f"missing matrix files: {missing}", file=sys.stderr)
        return 2

    results = [check_matrix(path) for path in matrix_paths]
    report: dict[str, Any] = {
        "question_id": QUESTION_ID,
        "runner": "acceptance/run_acceptance.py",
        "policy_declaration": str(POLICY_PATH.relative_to(ROOT)),
        "matrix_count": len(results),
        "matrices": results,
        "passed": all(result["passed"] for result in results),
    }

    write_json(EVIDENCE_DIR / "run-report.json", report)
    report_markdown = render_markdown_report(report)
    (EVIDENCE_DIR / "acceptance-report.md").write_text(report_markdown, encoding="utf-8")

    print("=" * 72)
    for result in results:
        passed_checks = sum(1 for check in result["checks"] if check["ok"])
        total = len(result["checks"])
        denied = [
            record["variable"]
            for record in result["decisions"]
            if record["outcome"] == "denied"
        ]
        target = result["probe"]["selected_target"]
        status = "PASS" if result["passed"] else "FAIL"
        print(
            f"[{status}] matrix={result['matrix_id']} checks={passed_checks}/{total} "
            f"probe_target={target!r} denied={denied}"
        )
        for check in result["checks"]:
            if not check["ok"]:
                print(f"    FAIL {check['name']}: {check['detail']}")
    print("=" * 72)
    print(f"report: {EVIDENCE_DIR / 'run-report.json'}")
    print(f"markdown: {EVIDENCE_DIR / 'acceptance-report.md'}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
