#!/usr/bin/env python3
"""On-call drill for the build-group custom validator rollout.

Runs the three mandatory drill scenarios plus the rollback baseline against
the local call-recording class ``recording_validator.RecordingValidator``:

  1. standard-enable        -- ``--validator-class`` active; record every rule
                               callback position and the final verdict, and
                               build the main-rule vs ``$ref`` sub-rule
                               authorization-consistency matrix.
  2. config-read-unused     -- the specifier is imported (config read) but the
                               mode guard rejects it before any validation, so
                               zero rule callbacks occur.
  3. init-failure           -- the class resolves but cannot be adapted /
                               initialized; the tool fails closed and emits
                               ``state=custom-validation-not-run``.
  4. rollback-old-path      -- no ``--validator-class``; the built-in dialect
                               path runs and passes the same bad instance,
                               i.e. the documented "old way" rollback state.

Outputs (under ``evidence/``):
  - ``calls/<scenario>.jsonl``  raw recorder events per subprocess run
  - ``drill-evidence.json``     full machine-readable evidence
  - ``drill-report.txt``        human-readable report for the approval pack

Exit code 0 means every drill expectation was observed; 1 means the drill
itself failed (environment or behavior mismatch). It does NOT approve the
production rollout -- the deployer/approver reads the matrix and runbook.

Usage:
    .venv/bin/python drills/custom_validator/run_drill.py
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

KIT_DIR = Path(__file__).resolve().parent
DRILLS_DIR = KIT_DIR.parent
REPO_ROOT = DRILLS_DIR.parent
REPO_SRC = REPO_ROOT / "src"
FIXTURES = KIT_DIR / "fixtures"
EVIDENCE_DIR = KIT_DIR / "evidence"
CALLS_DIR = EVIDENCE_DIR / "calls"

RECORDER_SPEC = "recording_validator:RecordingValidator"
INCOMPATIBLE_SPEC = "recording_validator:IncompatibleValidator"

ROOT_SCHEMA = FIXTURES / "root.schema.json"
INSTANCE_BAD = FIXTURES / "instance-bad.json"
INSTANCE_GOOD = FIXTURES / "instance-good.json"


def find_venv_python() -> Path | None:
    for name in ("python", "python3"):
        candidate = REPO_ROOT / ".venv" / "bin" / name
        if candidate.exists():
            return candidate
    return None


def reexec_into_venv() -> None:
    """Run the drill with the repo virtualenv when launched by another python."""
    venv_python = find_venv_python()
    if venv_python is None:
        return
    if Path(sys.executable).resolve() == venv_python.resolve():
        return
    if os.environ.get("CJ_DRILL_REEXEC") == "1":
        return
    os.environ["CJ_DRILL_REEXEC"] = "1"
    os.execv(
        str(venv_python),
        [str(venv_python), str(Path(__file__).resolve()), *sys.argv[1:]],
    )


def read_call_log(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def run_cli(
    scenario: str, args: list[str], *, log_name: str
) -> tuple[int, str, str, list[dict[str, Any]]]:
    CALLS_DIR.mkdir(parents=True, exist_ok=True)
    log_path = CALLS_DIR / f"{log_name}.jsonl"
    if log_path.exists():
        log_path.unlink()

    python = str(find_venv_python() or Path(sys.executable))
    env = os.environ.copy()
    env["RECORDER_LOG"] = str(log_path)
    pythonpath = [str(KIT_DIR), str(REPO_SRC)]
    if env.get("PYTHONPATH"):
        pythonpath.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(pythonpath)
    env["PYTHONWARNINGS"] = "ignore"

    proc = subprocess.run(
        [python, "-m", "check_jsonschema", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    return proc.returncode, proc.stdout, proc.stderr, read_call_log(log_path)


def check(name: str, ok: bool, detail: str) -> dict[str, Any]:
    return {"check": name, "ok": bool(ok), "detail": detail}


@dataclasses.dataclass
class ScenarioReport:
    name: str
    title: str
    purpose: str
    args: list[str]
    expected_rc: int
    rc: int
    passed: bool
    checks: list[dict[str, Any]]
    events: list[dict[str, Any]]
    stdout: str
    stderr: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def resolve_ref_target(
    root_schema: dict[str, Any], schema_path: Path, ref: str
) -> tuple[dict[str, Any], str]:
    if ref.startswith("#"):
        target: Any = root_schema
        fragment = ref[1:].lstrip("/")
        if fragment:
            for part in fragment.split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                target = target[part]
        return target, f"internal fragment {ref}"
    rel = ref.split("#", 1)[0]
    target_path = (schema_path.parent / rel).resolve()
    return (
        json.loads(target_path.read_text(encoding="utf-8")),
        f"file {target_path.name}",
    )


def build_consistency_matrix() -> list[dict[str, Any]]:
    """Replicate jsonschema's evolve() class choice for every root $ref.

    ``Validator.descend`` evolves with ``validator_for(target_schema,
    default=self.__class__)``.  A target carrying a known ``$schema`` resolves
    to the stock draft class (dropping the custom keyword callbacks); a target
    without ``$schema`` (or with an unknown one) keeps the adapted custom
    class.  This matrix is the static half of the approval evidence; the
    recorder JSONL is the observed half.
    """
    sys.path.insert(0, str(KIT_DIR))
    sys.path.insert(0, str(REPO_SRC))
    import jsonschema.validators  # noqa: E402
    import recording_validator as recorder  # noqa: E402

    from check_jsonschema.regex_variants import (  # noqa: E402
        RegexImplementation,
        RegexVariantName,
    )
    from check_jsonschema.schema_loader.main import (  # noqa: E402
        _extend_with_pattern_implementation,
    )

    root_schema = json.loads(ROOT_SCHEMA.read_text(encoding="utf-8"))
    effective_class = _extend_with_pattern_implementation(
        recorder.RecordingValidator,
        RegexImplementation(RegexVariantName.default),
    )

    matrix: list[dict[str, Any]] = []
    for branch, subschema in root_schema.get("properties", {}).items():
        if not isinstance(subschema, dict) or "$ref" not in subschema:
            continue
        ref = subschema["$ref"]
        target, location = resolve_ref_target(root_schema, ROOT_SCHEMA, ref)
        chosen = jsonschema.validators.validator_for(target, default=effective_class)
        properties_cb = chosen.VALIDATORS.get("properties")
        cb_func = getattr(properties_cb, "__func__", properties_cb)
        cb_qualname = getattr(cb_func, "__qualname__", str(cb_func))
        recorder_active = "recording_properties" in cb_qualname
        matrix.append(
            {
                "branch": branch,
                "ref": ref,
                "target_location": location,
                "target_dialect": target.get("$schema"),
                "chosen_validator_class": (
                    f"{chosen.__module__}.{chosen.__qualname__}"
                ),
                "recorder_callback_active": recorder_active,
                "rule_position": "properties keyword of the $ref target",
            }
        )
    return matrix


def bad_instance_values() -> dict[str, str]:
    doc = json.loads(INSTANCE_BAD.read_text(encoding="utf-8"))
    values: dict[str, str] = {"<root title>": doc["title"]}
    root_schema = json.loads(ROOT_SCHEMA.read_text(encoding="utf-8"))
    for branch, subschema in root_schema["properties"].items():
        if isinstance(subschema, dict) and "$ref" in subschema:
            values[branch] = doc[branch]["title"]
    return values


def scenario_standard_enable(matrix: list[dict[str, Any]]) -> ScenarioReport:
    args = [
        "--schemafile",
        str(ROOT_SCHEMA),
        "--validator-class",
        RECORDER_SPEC,
        "--explain-validation",
        str(INSTANCE_BAD),
    ]
    rc, stdout, stderr, events = run_cli(
        "standard-enable", args, log_name="standard-enable-bad"
    )
    output = stdout + "\n" + stderr
    checks: list[dict[str, Any]] = []

    checks.append(check("exit code is 1 (custom denial blocks)", rc == 1, f"rc={rc}"))
    checks.append(
        check(
            "authz denial message reaches reporter output",
            "BUILD_GROUP_AUTHZ_DENIED" in output,
            (
                "BUILD_GROUP_AUTHZ_DENIED present"
                if "BUILD_GROUP_AUTHZ_DENIED" in output
                else "missing denial message"
            ),
        )
    )
    checks.append(
        check(
            "explain profile records custom selection",
            "validator_selection: custom-class" in stderr
            and f"validator_requested: {RECORDER_SPEC}" in stderr,
            "profile on stderr",
        )
    )
    checks.append(
        check(
            "explain profile lists the recorder rule callback",
            "rule=properties callback=recording_validator.recording_properties"
            in stderr,
            "keyword callback inventory includes recorder",
        )
    )

    callbacks = [e for e in events if e.get("kind") == "callback"]
    decisions = [e for e in events if e.get("kind") == "decision"]
    checks.append(
        check(
            "recorder callbacks were actually invoked",
            len(callbacks) >= 2,
            f"{len(callbacks)} properties callback event(s)",
        )
    )

    denied_values = {e.get("value") for e in decisions if e.get("verdict") == "deny"}
    expected = bad_instance_values()
    expected_denied = {expected["<root title>"]}
    for row in matrix:
        if row["recorder_callback_active"]:
            expected_denied.add(expected[row["branch"]])
    checks.append(
        check(
            "observed denials match the consistency matrix",
            denied_values == expected_denied,
            f"observed={sorted(v for v in denied_values if v)} "
            f"expected={sorted(expected_denied)}",
        )
    )

    inactive_branches = [
        r["branch"] for r in matrix if not r["recorder_callback_active"]
    ]
    leaked = [b for b in inactive_branches if expected[b] in denied_values]
    checks.append(
        check(
            "no authorization decision came from matrix-inactive ref branches",
            not leaked,
            f"inactive branches={inactive_branches}; leaked denials={leaked}",
        )
    )

    return ScenarioReport(
        name="standard-enable",
        title="Standard enable: recording class active on the bad instance",
        purpose=(
            "Verify the custom class enters the main rule and the $ref sub-rules "
            "that keep the same authorization choice, and record callback "
            "positions plus the final verdict."
        ),
        args=args,
        expected_rc=1,
        rc=rc,
        passed=all(c["ok"] for c in checks),
        checks=checks,
        events=events,
        stdout=stdout,
        stderr=stderr,
    )


def scenario_standard_enable_good() -> ScenarioReport:
    args = [
        "--schemafile",
        str(ROOT_SCHEMA),
        "--validator-class",
        RECORDER_SPEC,
        str(INSTANCE_GOOD),
    ]
    rc, stdout, stderr, events = run_cli(
        "standard-enable-good", args, log_name="standard-enable-good"
    )
    decisions = [e for e in events if e.get("kind") == "decision"]
    callbacks = [e for e in events if e.get("kind") == "callback"]
    checks = [
        check("good instance exits 0", rc == 0, f"rc={rc}"),
        check(
            "reporter prints validation done",
            "validation done" in stdout,
            stdout.strip()[:120],
        ),
        check(
            "no denial decisions on good instance",
            not decisions,
            f"{len(decisions)} decision(s)",
        ),
        check(
            "callbacks still fire",
            len(callbacks) >= 2,
            f"{len(callbacks)} callback event(s)",
        ),
    ]
    return ScenarioReport(
        name="standard-enable-good",
        title="Standard enable: recording class passes the compliant instance",
        purpose=(
            "Prove the recording class is behavior-preserving when no marker "
            "is present."
        ),
        args=args,
        expected_rc=0,
        rc=rc,
        passed=all(c["ok"] for c in checks),
        checks=checks,
        events=events,
        stdout=stdout,
        stderr=stderr,
    )


def scenario_config_read_unused() -> ScenarioReport:
    args = [
        "--builtin-schema",
        "vendor.github-workflows",
        "--validator-class",
        RECORDER_SPEC,
        str(INSTANCE_GOOD),
    ]
    rc, stdout, stderr, events = run_cli(
        "config-read-unused", args, log_name="config-read-unused"
    )
    kinds = [e.get("kind") for e in events]
    checks = [
        check("mode guard exits 2 (usage error)", rc == 2, f"rc={rc}"),
        check(
            "guard message names the schema-mode restriction",
            "--validator-class can only be used with --schemafile" in stderr,
            stderr.strip().splitlines()[-1] if stderr.strip() else "(no stderr)",
        ),
        check(
            "module was imported (configuration was read)",
            "module-loaded" in kinds,
            f"event kinds={kinds}",
        ),
        check(
            "zero rule callbacks (class never participated in validation)",
            not any(k == "callback" for k in kinds),
            f"event kinds={kinds}",
        ),
    ]
    return ScenarioReport(
        name="config-read-unused",
        title="Config read but unused: flag combined with --builtin-schema",
        purpose=(
            "Show that a specifier can be imported at CLI parse time yet never "
            "reach a validator: the mode guard rejects the combination first."
        ),
        args=args,
        expected_rc=2,
        rc=rc,
        passed=all(c["ok"] for c in checks),
        checks=checks,
        events=events,
        stdout=stdout,
        stderr=stderr,
    )


def scenario_init_failure() -> ScenarioReport:
    args = [
        "--schemafile",
        str(ROOT_SCHEMA),
        "--validator-class",
        INCOMPATIBLE_SPEC,
        "--explain-validation",
        str(INSTANCE_GOOD),
    ]
    rc, stdout, stderr, events = run_cli("init-failure", args, log_name="init-failure")
    kinds = [e.get("kind") for e in events]
    checks = [
        check("build failure exits 1 (fail closed)", rc == 1, f"rc={rc}"),
        check(
            "stable not-run marker is logged",
            "state=custom-validation-not-run" in stderr
            and "The custom validator did not run" in stderr,
            (
                "marker present"
                if "state=custom-validation-not-run" in stderr
                else "marker missing"
            ),
        ),
        check(
            "marker names the configured specifier",
            f"validator={INCOMPATIBLE_SPEC}" in stderr,
            "specifier in marker",
        ),
        check(
            "generic build error and traceback are still emitted",
            "Error: Unexpected Error building schema validator" in stderr,
            "generic error present",
        ),
        check(
            "module imported but no rule callback ran",
            "module-loaded" in kinds and not any(k == "callback" for k in kinds),
            f"event kinds={kinds}",
        ),
        check(
            "no success verdict is printed",
            "validation done" not in stdout,
            "stdout has no success line",
        ),
    ]
    return ScenarioReport(
        name="init-failure",
        title="Initialization failure: resolvable class without validator surface",
        purpose=(
            "Verify the failure record distinguishes 'custom validation did "
            "not run' from an old-path pass and that the tool does not fall back."
        ),
        args=args,
        expected_rc=1,
        rc=rc,
        passed=all(c["ok"] for c in checks),
        checks=checks,
        events=events,
        stdout=stdout,
        stderr=stderr,
    )


def scenario_rollback_old_path() -> ScenarioReport:
    args = [
        "--schemafile",
        str(ROOT_SCHEMA),
        "--explain-validation",
        str(INSTANCE_BAD),
    ]
    rc, stdout, stderr, events = run_cli(
        "rollback-old-path", args, log_name="rollback-old-path"
    )
    checks = [
        check("old path exits 0 on the marker instance", rc == 0, f"rc={rc}"),
        check(
            "old path reports validation done",
            "validation done" in stdout,
            stdout.strip()[:120],
        ),
        check(
            "profile selects the built-in dialect path",
            "validator_selection: builtin-dialect" in stderr,
            "builtin profile on stderr",
        ),
        check(
            "profile explains the root dialect",
            "dialect_uri: https://json-schema.org/draft/2020-12/schema" in stderr,
            "dialect URI recorded",
        ),
        check(
            "recorder module never ran (no call events)",
            events == [],
            f"{len(events)} recorder event(s)",
        ),
    ]
    return ScenarioReport(
        name="rollback-old-path",
        title="Rollback baseline: original configuration without --validator-class",
        purpose=(
            "Capture the 'normal pass via the old approach' state for the same "
            "instance the custom rule rejects, so rollback evidence is explicit."
        ),
        args=args,
        expected_rc=0,
        rc=rc,
        passed=all(c["ok"] for c in checks),
        checks=checks,
        events=events,
        stdout=stdout,
        stderr=stderr,
    )


def render_report(
    scenarios: list[ScenarioReport], matrix: list[dict[str, Any]], overall: bool
) -> str:
    lines: list[str] = []
    lines.append("check-jsonschema custom-validator rollout drill")
    lines.append("=" * 64)
    lines.append(f"generated_at: {dt.datetime.now().isoformat(timespec='seconds')}")
    lines.append(f"repo_root:    {REPO_ROOT}")
    lines.append(f"python:       {platform.python_version()} ({platform.platform()})")
    lines.append("")
    lines.append("Authorization consistency matrix (main rule vs $ref sub-rules)")
    lines.append("-" * 64)
    lines.append(f"{'branch':<34} {'target dialect':<42} recorder")
    for row in matrix:
        dialect = row["target_dialect"] or "(none)"
        lines.append(
            f"{row['branch']:<34} {dialect:<42} "
            f"{'ACTIVE' if row['recorder_callback_active'] else 'NOT INVOKED'}"
        )
    consistent = all(row["recorder_callback_active"] for row in matrix)
    lines.append("")
    lines.append(
        "matrix conclusion: "
        + (
            "every ref target keeps the custom authorization callback"
            if consistent
            else "some $ref targets switch to stock draft classes; the custom "
            "authorization rule does NOT run there"
        )
    )
    lines.append("")
    for scenario in scenarios:
        lines.append("=" * 64)
        lines.append(f"[{scenario.name}] {scenario.title}")
        lines.append(f"purpose: {scenario.purpose}")
        lines.append(
            f"result: {'PASS' if scenario.passed else 'FAIL'} "
            f"(expected rc={scenario.expected_rc}, observed rc={scenario.rc})"
        )
        for c in scenario.checks:
            mark = "ok  " if c["ok"] else "FAIL"
            lines.append(f"  [{mark}] {c['check']} -- {c['detail']}")
        decision_values = [
            e.get("value") for e in scenario.events if e.get("kind") == "decision"
        ]
        if decision_values:
            lines.append(f"  final verdicts (deny): {decision_values}")
    lines.append("=" * 64)
    lines.append("DRILL SELF-CHECK: " + ("PASS" if overall else "FAIL"))
    lines.append(
        "Reminder: a passing drill verifies the instrumented behavior; the "
        "production enable/rollback decision follows "
        "docs/custom-validator-rollout.rst and requires the approver to sign "
        "off the consistency matrix for each project's real ref topology."
    )
    return "\n".join(lines)


def main() -> int:
    reexec_into_venv()
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    CALLS_DIR.mkdir(parents=True, exist_ok=True)

    try:
        import importlib.metadata

        tool_version = importlib.metadata.version("check-jsonschema")
    except Exception:
        tool_version = "unknown"

    matrix = build_consistency_matrix()
    scenarios = [
        scenario_standard_enable(matrix),
        scenario_standard_enable_good(),
        scenario_config_read_unused(),
        scenario_init_failure(),
        scenario_rollback_old_path(),
    ]
    overall = all(s.passed for s in scenarios)

    report = render_report(scenarios, matrix, overall)
    report_path = EVIDENCE_DIR / "drill-report.txt"
    report_path.write_text(report + "\n", encoding="utf-8")

    evidence = {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "tool": {
            "name": "check-jsonschema",
            "version": tool_version,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "repo_root": str(REPO_ROOT),
        "recording_spec": RECORDER_SPEC,
        "matrix": matrix,
        "consistent_authorization_across_refs": all(
            row["recorder_callback_active"] for row in matrix
        ),
        "scenarios": [s.to_dict() for s in scenarios],
        "overall_pass": overall,
    }
    evidence_path = EVIDENCE_DIR / "drill-evidence.json"
    evidence_path.write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    print(report)
    print(f"\nEvidence written to: {evidence_path}")
    print(f"Report written to:  {report_path}")
    print(f"Raw call logs:       {CALLS_DIR}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
