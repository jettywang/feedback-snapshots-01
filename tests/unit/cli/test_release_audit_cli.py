from __future__ import annotations

import json

import pytest

from check_jsonschema import main as cli_main


def test_audit_release_accepts_builtin_without_instances(cli_runner):
    result = cli_runner.invoke(
        cli_main, ["--audit-release", "--builtin-schema", "vendor.github-workflows"]
    )
    assert result.exit_code == 0, result.output + result.stderr
    assert "vendor.github-workflows" in result.output
    assert "approval path: builtin" in result.output


def test_audit_release_rejects_instance_files(cli_runner, tmp_path):
    f = tmp_path / "foo.json"
    f.touch()
    result = cli_runner.invoke(
        cli_main,
        ["--audit-release", "--builtin-schema", "vendor.github-workflows", str(f)],
    )
    assert result.exit_code == 2
    assert "does not accept instance files" in result.stderr


def test_audit_release_requires_one_schema_source(cli_runner):
    result = cli_runner.invoke(cli_main, ["--audit-release"])
    assert result.exit_code == 2
    assert "exactly one" in result.stderr


def test_audit_release_rejects_metaschema(cli_runner):
    result = cli_runner.invoke(
        cli_main,
        ["--audit-release", "--check-metaschema"],
    )
    assert result.exit_code == 2
    assert "cannot be combined with --check-metaschema" in result.stderr


def test_audit_all_rejects_instance_files(cli_runner, tmp_path):
    f = tmp_path / "foo.json"
    f.touch()
    result = cli_runner.invoke(
        cli_main, ["--audit-all-builtin", str(f)]
    )
    assert result.exit_code == 2
    assert "does not accept instance files" in result.stderr


def test_audit_all_json_reports_release_ready(cli_runner):
    result = cli_runner.invoke(
        cli_main, ["--audit-all-builtin", "-o", "json"]
    )
    data = json.loads(result.output)
    assert "release_ready" in data
    assert len(data["groups"]) > 1
    # drone-ci references a companion which is not bundled, so the sweep flags it
    groups = {group["group"]: group for group in data["groups"]}
    if "vendor.drone-ci" in groups:
        assert groups["vendor.drone-ci"]["status"] == "pending"
        names = {m["name"] for m in groups["vendor.drone-ci"]["materials"]}
        assert "kubernetes-definitions.json" in names


def test_audit_local_reports_own_approval_path(cli_runner, tmp_path):
    schema = tmp_path / "schema.json"
    schema.write_text(
        json.dumps({"$schema": "http://json-schema.org/draft-07/schema", "type": "object"})
    )
    result = cli_runner.invoke(
        cli_main, ["--audit-release", "--schemafile", str(schema)]
    )
    assert result.exit_code == 0, result.output + result.stderr
    assert "approval path: local" in result.output


def test_audit_local_with_unresolved_companion_is_pending(cli_runner, tmp_path):
    schema = tmp_path / "schema.json"
    schema.write_text(
        json.dumps(
            {
                "$schema": "http://json-schema.org/draft-07/schema",
                "properties": {"jobs": {"$ref": "missing.json"}},
            }
        )
    )
    result = cli_runner.invoke(
        cli_main, ["--audit-release", "--schemafile", str(schema)]
    )
    assert result.exit_code == 1
    assert "missing.json" in result.output
