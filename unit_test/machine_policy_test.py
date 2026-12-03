from __future__ import annotations

import json
from pathlib import Path

import pytest

from cibuildwheel.bashlex_eval import extract_parameter_names
from cibuildwheel.environment import parse_environment
from cibuildwheel.machine_policy import (
    MACHINE_DECISION_LOG_ENV_VAR,
    MACHINE_POLICY_ENV_VAR,
    MACHINE_PROTECTED_VARS_ENV_VAR,
    MachineProtectionPolicy,
    ProtectedVariable,
    ProtectedVariableOverrideError,
)
from cibuildwheel.options import CommandLineArguments, Options

POLICY_TOML = """
version = 1
owner = "release-machine"

[protected]
MACHINE_BUILD_TARGET = { value = "cp312-macosx_arm64", source = "release-machine:target-selector" }
BUILD_PROTECTION_ENABLED = { value = "1", source = "release-machine:protection-switch" }
PLAIN_SWITCH = "on"
"""

MATRIX_SOURCE = "ci-matrix:test (acceptance/matrices/matrix-test.toml)"


def make_policy(tmp_path: Path, *, strict: bool = False) -> MachineProtectionPolicy:
    policy_file = tmp_path / "machine-policy.toml"
    policy_file.write_text(POLICY_TOML, encoding="utf-8")
    return MachineProtectionPolicy.from_declaration(policy_file, strict=strict)


def test_extract_parameter_names_tracks_references_in_order() -> None:
    assert extract_parameter_names("$ORDINARY_BASE-beta") == ["ORDINARY_BASE"]
    assert extract_parameter_names("${A} and $B") == ["A", "B"]
    assert extract_parameter_names("plain-value") == []
    assert extract_parameter_names("") == []
    assert extract_parameter_names("$A $A $B") == ["A", "B"]


def test_policy_loads_toml_inline_tables_and_plain_strings(tmp_path: Path) -> None:
    policy = make_policy(tmp_path)

    assert policy.protected_names == {
        "MACHINE_BUILD_TARGET",
        "BUILD_PROTECTION_ENABLED",
        "PLAIN_SWITCH",
    }
    assert policy.authoritative_value("MACHINE_BUILD_TARGET") == "cp312-macosx_arm64"
    assert policy.authoritative_value("PLAIN_SWITCH") == "on"
    assert policy.source_of("MACHINE_BUILD_TARGET") == "release-machine:target-selector"


def test_policy_loads_json_declaration(tmp_path: Path) -> None:
    policy_file = tmp_path / "machine-policy.json"
    policy_file.write_text(
        json.dumps(
            {
                "owner": "release-machine",
                "protected": {"JSON_SWITCH": {"value": "42", "source": "machine:json"}},
            }
        ),
        encoding="utf-8",
    )

    policy = MachineProtectionPolicy.from_declaration(policy_file)

    assert policy.authoritative_value("JSON_SWITCH") == "42"
    assert policy.source_of("JSON_SWITCH") == "machine:json"


def test_policy_from_environment_protected_vars() -> None:
    env = {"BUILD_TARGET": "cp312-linux_x86_64", "OTHER": "keep"}

    assert MachineProtectionPolicy.from_environment({}) is None
    assert MachineProtectionPolicy.from_environment({"UNRELATED": "x"}) is None

    policy = MachineProtectionPolicy.from_environment(
        {**env, MACHINE_PROTECTED_VARS_ENV_VAR: "BUILD_TARGET"}
    )
    assert policy is not None
    assert policy.authoritative_value("BUILD_TARGET") == "cp312-linux_x86_64"
    assert policy.is_protected("OTHER") is False


def test_policy_from_environment_loads_file_and_decision_log(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(POLICY_TOML, encoding="utf-8")
    log_file = tmp_path / "decisions.jsonl"

    policy = MachineProtectionPolicy.from_environment(
        {
            MACHINE_POLICY_ENV_VAR: str(policy_file),
            MACHINE_DECISION_LOG_ENV_VAR: str(log_file),
        }
    )

    assert policy is not None
    assert policy.decision_log == log_file
    assert policy.is_protected("BUILD_PROTECTION_ENABLED")


def test_ordinary_sequential_chain_is_evaluated_and_allowed(tmp_path: Path) -> None:
    policy = make_policy(tmp_path)
    recipe = "ORDINARY_BASE=alpha ORDINARY_DERIVED=$ORDINARY_BASE-beta NORMAL_CONFIG=matrix"
    environment = parse_environment(recipe, source=MATRIX_SOURCE, policy=policy)

    resolved = environment.as_dictionary(prev_environment={"NORMAL_CONFIG": "release-default"})

    assert resolved["ORDINARY_BASE"] == "alpha"
    assert resolved["ORDINARY_DERIVED"] == "alpha-beta"
    assert resolved["NORMAL_CONFIG"] == "matrix"
    assert [record.outcome for record in policy.records] == ["allowed", "allowed", "allowed"]
    assert all(record.source == MATRIX_SOURCE for record in policy.records)
    derived = policy.records[1]
    assert derived.references == ("ORDINARY_BASE",)


def test_machine_values_are_seeded_into_resolved_environment(tmp_path: Path) -> None:
    policy = make_policy(tmp_path)
    environment = parse_environment("ORDINARY=x", source=MATRIX_SOURCE, policy=policy)

    resolved = environment.as_dictionary(prev_environment={})

    assert resolved["MACHINE_BUILD_TARGET"] == "cp312-macosx_arm64"
    assert resolved["BUILD_PROTECTION_ENABLED"] == "1"
    assert policy.check_integrity(resolved) == []


def test_direct_protected_override_is_denied_and_machine_value_kept(tmp_path: Path) -> None:
    policy = make_policy(tmp_path)
    recipe = "BUILD_PROTECTION_ENABLED=false PLAIN_SWITCH=off"
    environment = parse_environment(recipe, source=MATRIX_SOURCE, policy=policy)

    resolved = environment.as_dictionary(
        prev_environment={"BUILD_PROTECTION_ENABLED": "1", "PLAIN_SWITCH": "on"}
    )

    assert resolved["BUILD_PROTECTION_ENABLED"] == "1"
    assert resolved["PLAIN_SWITCH"] == "on"
    denied = policy.records_for("denied")
    assert [record.variable for record in denied] == ["BUILD_PROTECTION_ENABLED", "PLAIN_SWITCH"]
    record = denied[0]
    assert record.outcome == "denied"
    assert record.source == MATRIX_SOURCE
    assert record.assignment == "BUILD_PROTECTION_ENABLED=false"
    assert record.requested_value == "false"
    assert record.references == ()
    assert record.retained_value == "1"
    assert "release-machine:protection-switch" in record.reason
    assert policy.check_integrity(resolved) == []


def test_indirect_protected_override_is_denied_with_references(tmp_path: Path) -> None:
    policy = make_policy(tmp_path)
    recipe = (
        "MATRIX_TARGET_OVERRIDE=cp313-macosx_x86_64 "
        "MACHINE_BUILD_TARGET=$MATRIX_TARGET_OVERRIDE"
    )
    environment = parse_environment(recipe, source=MATRIX_SOURCE, policy=policy)

    resolved = environment.as_dictionary(prev_environment={})

    # The ordinary source variable updates normally...
    assert resolved["MATRIX_TARGET_OVERRIDE"] == "cp313-macosx_x86_64"
    # ...but the machine-owned target is not replaced by the indirect value.
    assert resolved["MACHINE_BUILD_TARGET"] == "cp312-macosx_arm64"

    target_decision = next(r for r in policy.records if r.variable == "MACHINE_BUILD_TARGET")
    assert target_decision.outcome == "denied"
    assert target_decision.references == ("MATRIX_TARGET_OVERRIDE",)
    assert target_decision.requested_value == "cp313-macosx_x86_64"
    assert target_decision.retained_value == "cp312-macosx_arm64"
    assert "indirect value" in target_decision.reason


def test_later_assignment_referencing_protected_name_sees_machine_value(tmp_path: Path) -> None:
    policy = make_policy(tmp_path)
    recipe = (
        "MACHINE_BUILD_TARGET=evil-target "
        "TARGET_ECHO=$MACHINE_BUILD_TARGET"
    )
    environment = parse_environment(recipe, source=MATRIX_SOURCE, policy=policy)

    resolved = environment.as_dictionary(prev_environment={})

    assert resolved["MACHINE_BUILD_TARGET"] == "cp312-macosx_arm64"
    assert resolved["TARGET_ECHO"] == "cp312-macosx_arm64"
    echo_decision = next(r for r in policy.records if r.variable == "TARGET_ECHO")
    assert echo_decision.outcome == "allowed"
    assert echo_decision.references == ("MACHINE_BUILD_TARGET",)


def test_prepended_pass_through_assignment_to_protected_name_is_denied(tmp_path: Path) -> None:
    """Covers the inheritance/pass-through path: not just the initial env."""
    policy = make_policy(tmp_path)
    environment = parse_environment("ORDINARY=ok", source=MATRIX_SOURCE, policy=policy)
    environment.add(
        "BUILD_PROTECTION_ENABLED",
        "0",
        prepend=True,
        source="environment-pass BUILD_PROTECTION_ENABLED from process environment",
    )

    resolved = environment.as_dictionary(prev_environment={"BUILD_PROTECTION_ENABLED": "1"})

    assert resolved["BUILD_PROTECTION_ENABLED"] == "1"
    denied = policy.records_for("denied")
    assert len(denied) == 1
    assert denied[0].source == "environment-pass BUILD_PROTECTION_ENABLED from process environment"
    assert denied[0].assignment == "BUILD_PROTECTION_ENABLED=0"


def test_strict_policy_raises_on_denied_override(tmp_path: Path) -> None:
    policy = make_policy(tmp_path, strict=True)
    environment = parse_environment(
        "BUILD_PROTECTION_ENABLED=false", source=MATRIX_SOURCE, policy=policy
    )

    with pytest.raises(ProtectedVariableOverrideError, match="machine-protected"):
        environment.as_dictionary(prev_environment={"BUILD_PROTECTION_ENABLED": "1"})

    assert len(policy.records_for("denied")) == 1


def test_decision_records_are_appended_to_jsonl_log(tmp_path: Path) -> None:
    log_file = tmp_path / "decisions.jsonl"
    policy_file = tmp_path / "machine-policy.toml"
    policy_file.write_text(POLICY_TOML, encoding="utf-8")
    policy = MachineProtectionPolicy.from_declaration(policy_file, decision_log=log_file)

    environment = parse_environment(
        "ORDINARY=ok BUILD_PROTECTION_ENABLED=false", source=MATRIX_SOURCE, policy=policy
    )
    environment.as_dictionary(prev_environment={})

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    logged = [json.loads(line) for line in lines]
    assert [entry["outcome"] for entry in logged] == ["allowed", "denied"]
    assert logged[1]["variable"] == "BUILD_PROTECTION_ENABLED"
    assert logged[1]["source"] == MATRIX_SOURCE


def test_check_integrity_reports_drift() -> None:
    policy = MachineProtectionPolicy(
        {"SWITCH": ProtectedVariable(name="SWITCH", value="1", source="machine:test")}
    )

    assert policy.check_integrity({"SWITCH": "1"}) == []
    problems = policy.check_integrity({"SWITCH": "0"})
    assert len(problems) == 1 and "SWITCH" in problems[0]


def test_options_cascade_enforces_machine_policy(tmp_path: Path) -> None:
    policy_file = tmp_path / "machine-policy.toml"
    policy_file.write_text(POLICY_TOML, encoding="utf-8")
    project_dir = tmp_path / "project"
    project_dir.mkdir()
    (project_dir / "pyproject.toml").write_text(
        '[project]\nname = "policy-options-fixture"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )

    env = {
        "PATH": "/usr/bin:/bin",
        MACHINE_POLICY_ENV_VAR: str(policy_file),
        "CIBW_ENVIRONMENT": (
            "ORDINARY_PARAM=matrix-value "
            "MACHINE_BUILD_TARGET=cp313-macosx_x86_64 "
            "BUILD_PROTECTION_ENABLED=false"
        ),
    }

    args = CommandLineArguments.defaults()
    args.package_dir = project_dir
    options = Options(platform="macos", command_line_arguments=args, env=env)

    assert options.machine_policy is not None
    assert options.reader.option_source("environment") == "environment variable CIBW_ENVIRONMENT"

    build_options = options.build_options(identifier=None)
    resolved = build_options.environment.as_dictionary(prev_environment=env)

    assert build_options.environment.policy is options.machine_policy
    assert resolved["ORDINARY_PARAM"] == "matrix-value"
    assert resolved["MACHINE_BUILD_TARGET"] == "cp312-macosx_arm64"
    assert resolved["BUILD_PROTECTION_ENABLED"] == "1"

    denied = options.machine_policy.records_for("denied")
    assert [record.variable for record in denied] == [
        "MACHINE_BUILD_TARGET",
        "BUILD_PROTECTION_ENABLED",
    ]
    assert all(record.source == "environment variable CIBW_ENVIRONMENT" for record in denied)
    assert options.machine_policy.check_integrity(resolved) == []


def test_options_without_machine_policy_keep_legacy_behavior(tmp_path: Path) -> None:
    project_dir = tmp_path / "project"
    project_dir.mkdir()
    (project_dir / "pyproject.toml").write_text(
        '[project]\nname = "no-policy-fixture"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )

    args = CommandLineArguments.defaults()
    args.package_dir = project_dir
    options = Options(
        platform="macos",
        command_line_arguments=args,
        env={"CIBW_ENVIRONMENT": "ANY_VAR=anything"},
    )

    assert options.machine_policy is None
    build_options = options.build_options(identifier=None)
    resolved = build_options.environment.as_dictionary(prev_environment={})
    assert resolved["ANY_VAR"] == "anything"
