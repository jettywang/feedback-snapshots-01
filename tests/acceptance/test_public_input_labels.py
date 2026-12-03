"""
Acceptance scenario for public input labels (DLP-style log sharing).

Two files share the basename ``config.json`` but belong to different approval
objects; one has a plain syntax error.  A third configuration is piped in on
standard input.  All three are checked in one plan with public labels.

The tests read back both JSON and text output, rerun with a changed input
order, and verify that label-to-diagnostic associations never cross and that
the public reports never disclose the machine-local absolute directories.
An opt-in ``--show-source`` view keeps the real source available to internal
on-call staff.
"""

from __future__ import annotations

import json

import pytest

SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "object",
    "required": ["approval", "count"],
    "properties": {
        "approval": {"type": "string"},
        "count": {"type": "integer"},
    },
}

ALPHA_BAD_SYNTAX = '{\n  "approval": "approval-alpha",\n  "count": 3,\n'
BETA_SCHEMA_VIOLATION = '{\n  "approval": "approval-beta",\n  "count": "seven"\n}\n'
PIPED_SCHEMA_VIOLATION = '{"approval": "pipeline-feed", "count": "pipe-x"}'


@pytest.fixture
def scenario(tmp_path):
    # A deliberately machine-like build root with an absolute directory.
    root = tmp_path / "build-host-4248"
    alpha_dir = root / "approval-alpha"
    beta_dir = root / "approval-beta"
    alpha_dir.mkdir(parents=True)
    beta_dir.mkdir(parents=True)

    schema_path = root / "config-schema.json"
    schema_path.write_text(json.dumps(SCHEMA))

    alpha = alpha_dir / "config.json"
    beta = beta_dir / "config.json"
    alpha.write_text(ALPHA_BAD_SYNTAX)
    beta.write_text(BETA_SCHEMA_VIOLATION)

    return {
        "root": root,
        "schema": schema_path,
        "alpha": alpha,
        "beta": beta,
        "alpha_label": "approval-alpha-config",
        "beta_label": "approval-beta-config",
        "pipe_label": "pipeline-feed-config",
        "pipe_payload": PIPED_SCHEMA_VIOLATION,
    }


def _label_args(scenario):
    return [
        "--label",
        f"{scenario['alpha']}={scenario['alpha_label']}",
        "--label",
        f"{scenario['beta']}={scenario['beta_label']}",
        "--label",
        f"-={scenario['pipe_label']}",
    ]


def _assert_public_report_is_clean(output: str, scenario) -> None:
    assert str(scenario["root"]) not in output
    assert "build-host-4248" not in output
    assert str(scenario["alpha"]) not in output
    assert str(scenario["beta"]) not in output


def test_labeled_json_correlates_every_input(run_line, scenario):
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "-o",
            "json",
            *_label_args(scenario),
            str(scenario["alpha"]),
            str(scenario["beta"]),
            "-",
        ],
        input=scenario["pipe_payload"],
    )
    assert result.exit_code == 1

    report = json.loads(result.stdout)
    assert report["status"] == "fail"

    parse_errors = report["parse_errors"]
    assert len(parse_errors) == 1
    parse_item = parse_errors[0]
    assert parse_item["filename"] == scenario["alpha_label"]
    assert f"Failed to parse {scenario['alpha_label']}" in parse_item["message"]
    assert "source" not in parse_item

    error_by_label = {item["filename"]: item for item in report["errors"]}
    assert set(error_by_label) == {
        scenario["beta_label"],
        scenario["pipe_label"],
    }

    beta_error = error_by_label[scenario["beta_label"]]
    assert beta_error["path"] == "$.count"
    assert "'seven' is not of type 'integer'" in beta_error["message"]
    assert "source" not in beta_error

    pipe_error = error_by_label[scenario["pipe_label"]]
    assert pipe_error["path"] == "$.count"
    assert "'pipe-x' is not of type 'integer'" in pipe_error["message"]
    assert "source" not in pipe_error

    _assert_public_report_is_clean(result.stdout, scenario)
    _assert_public_report_is_clean(result.stderr, scenario)


def test_labeled_text_correlates_every_input(run_line, scenario):
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "--color",
            "never",
            *_label_args(scenario),
            str(scenario["alpha"]),
            str(scenario["beta"]),
            "-",
        ],
        input=scenario["pipe_payload"],
    )
    assert result.exit_code == 1

    out = result.stdout
    assert f"Failed to parse {scenario['alpha_label']}" in out
    assert scenario["alpha_label"] in out
    assert f"{scenario['beta_label']}::$.count: 'seven' is not of type 'integer'" in out
    assert f"{scenario['pipe_label']}::$.count: 'pipe-x' is not of type 'integer'" in out

    _assert_public_report_is_clean(out, scenario)
    assert result.stderr == ""


@pytest.mark.parametrize("output_format", ["json", "text"])
def test_reordered_inputs_keep_label_association(run_line, scenario, output_format):
    # New order: piped stdin first, then beta, then the malformed alpha.
    args = [
        "check-jsonschema",
        "--schemafile",
        str(scenario["schema"]),
        "-o",
        output_format,
        "--color",
        "never",
        *_label_args(scenario),
        "-",
        str(scenario["beta"]),
        str(scenario["alpha"]),
    ]
    result = run_line(args, input=scenario["pipe_payload"])
    assert result.exit_code == 1

    if output_format == "json":
        report = json.loads(result.stdout)
        assert [item["filename"] for item in report["parse_errors"]] == [
            scenario["alpha_label"]
        ]
        error_by_label = {item["filename"]: item for item in report["errors"]}
        assert set(error_by_label) == {
            scenario["beta_label"],
            scenario["pipe_label"],
        }
        assert "'seven'" in error_by_label[scenario["beta_label"]]["message"]
        assert "'pipe-x'" in error_by_label[scenario["pipe_label"]]["message"]
        _assert_public_report_is_clean(result.stdout, scenario)
    else:
        out = result.stdout
        assert (
            f"{scenario['beta_label']}::$.count: 'seven' is not of type 'integer'" in out
        )
        assert (
            f"{scenario['pipe_label']}::$.count: 'pipe-x' is not of type 'integer'" in out
        )
        assert f"Failed to parse {scenario['alpha_label']}" in out
        _assert_public_report_is_clean(out, scenario)


def test_show_source_keeps_real_origin_for_internal_oncall(run_line, scenario):
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "-o",
            "json",
            "--show-source",
            *_label_args(scenario),
            str(scenario["alpha"]),
            str(scenario["beta"]),
            "-",
        ],
        input=scenario["pipe_payload"],
    )
    assert result.exit_code == 1
    report = json.loads(result.stdout)

    parse_item = report["parse_errors"][0]
    assert parse_item["filename"] == scenario["alpha_label"]
    assert parse_item["source"] == str(scenario["alpha"])

    error_by_label = {item["filename"]: item for item in report["errors"]}
    assert error_by_label[scenario["beta_label"]]["source"] == str(scenario["beta"])
    # stdin has no physical path; its identity remains the public label
    assert "source" not in error_by_label[scenario["pipe_label"]]

    text_result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "--color",
            "never",
            "--show-source",
            *_label_args(scenario),
            str(scenario["alpha"]),
            str(scenario["beta"]),
            "-",
        ],
        input=scenario["pipe_payload"],
    )
    assert text_result.exit_code == 1
    assert f"source: {scenario['alpha']}" in text_result.stdout
    assert f"{scenario['beta_label']} ({scenario['beta']})::$.count" in (
        text_result.stdout
    )


def test_labels_file_drives_same_plan(run_line, scenario, tmp_path):
    labels_file = tmp_path / "labels.json"
    labels_file.write_text(
        json.dumps(
            {
                str(scenario["alpha"]): "file-alpha-from-manifest",
                str(scenario["beta"]): "file-beta-from-manifest",
                "-": "file-pipe-from-manifest",
            }
        )
    )

    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "-o",
            "json",
            "--labels-file",
            str(labels_file),
            str(scenario["alpha"]),
            str(scenario["beta"]),
            "-",
        ],
        input=scenario["pipe_payload"],
    )
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert report["parse_errors"][0]["filename"] == "file-alpha-from-manifest"
    labels = {item["filename"] for item in report["errors"]}
    assert labels == {"file-beta-from-manifest", "file-pipe-from-manifest"}
    _assert_public_report_is_clean(result.stdout, scenario)


def test_duplicate_public_labels_are_rejected(run_line, scenario):
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "--label",
            f"{scenario['alpha']}=shared-label",
            "--label",
            f"{scenario['beta']}=shared-label",
            str(scenario["alpha"]),
            str(scenario["beta"]),
        ]
    )
    assert result.exit_code == 2
    combined = f"{result.stdout}\n{result.stderr}"
    assert "Duplicate public input label 'shared-label'" in combined


def test_malformed_label_spec_is_rejected(run_line, scenario):
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "--label",
            "no-equals-sign",
            str(scenario["alpha"]),
        ]
    )
    assert result.exit_code == 2
    combined = f"{result.stdout}\n{result.stderr}"
    assert "expected 'SOURCE=LABEL'" in combined


def test_unlabeled_run_keeps_path_identity_for_backwards_compat(run_line, scenario):
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "-o",
            "json",
            str(scenario["alpha"]),
        ]
    )
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert report["parse_errors"][0]["filename"] == str(scenario["alpha"])
    assert f"Failed to parse {scenario['alpha']}" in report["parse_errors"][0]["message"]


def test_labeled_stdin_parse_failure_uses_stdin_label(run_line, scenario):
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "-o",
            "json",
            "--label",
            "-=stdin-syntax-label",
            "-",
        ],
        input='{"approval": "broken", "count": ',
    )
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert report["status"] == "fail"
    assert report["errors"] == []
    assert len(report["parse_errors"]) == 1
    parse_item = report["parse_errors"][0]
    assert parse_item["filename"] == "stdin-syntax-label"
    assert parse_item["message"] == "Failed to parse stdin-syntax-label"


def test_unlabeled_stdin_keeps_stable_stdin_identity(run_line, scenario):
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(scenario["schema"]),
            "-o",
            "json",
            "-",
        ],
        input='{"approval": "pipe", "count": "bad"}',
    )
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert [item["filename"] for item in report["errors"]] == ["<stdin>"]
