"""Stage-ordering regression for the CI input convention (FB-58399).

The same Azure Pipelines record (a compile-time ``${{ each }}`` expression
wrapping a job list) is delivered through an extensionless file, an explicit
format override, and a stdin-like stream. These tests pin the contract that
format selection, parsing, the data transform, and the validator instance are
separate stages: successful parsing does not imply that the approved
azure-pipelines transform ran.
"""

from __future__ import annotations

import io

import pytest

from check_jsonschema.formats import FormatOptions
from check_jsonschema.identify_filetype import path_to_type
from check_jsonschema.instance_loader import InstanceLoader
from check_jsonschema.parsers import FailedFileLoadError
from check_jsonschema.regex_variants import RegexImplementation, RegexVariantName
from check_jsonschema.schema_loader import BuiltinSchemaLoader
from check_jsonschema.transforms import AZURE_TRANSFORM, Transform

AZURE_EACH_RECORD = """\
jobs:
  - ${{ each target in parameters.releaseTargets }}:
        - job: SecurityGate
          steps:
            - bash: echo "auditing ${{ target }}"
"""


class TrackingTransform(Transform):
    def __init__(self) -> None:
        super().__init__(on_data=AZURE_TRANSFORM.on_data)
        self.calls = 0

    def __call__(self, data):
        self.calls += 1
        return super().__call__(data)


def _load_once(files, **kwargs):
    loader = InstanceLoader(files, **kwargs)
    results = list(loader.iter_files())
    assert len(results) == 1
    return results[0]


def test_extensionless_record_defaults_to_json_and_parse_fails_before_transform(
    tmp_path,
):
    record = tmp_path / "security-gate.record"
    record.write_text(AZURE_EACH_RECORD)
    transform = TrackingTransform()

    name, data = _load_once(
        [open(record, "rb")],
        default_filetype="json",
        data_transform=transform,
    )

    assert name == str(record)
    assert isinstance(data, FailedFileLoadError)
    # The transform is only invoked after a successful parse, so a requested
    # transform never runs when format selection picks the wrong parser.
    assert transform.calls == 0


def test_extensionless_record_with_default_yaml_runs_azure_transform(tmp_path):
    record = tmp_path / "security-gate.record"
    record.write_text(AZURE_EACH_RECORD)

    name, data = _load_once(
        [open(record, "rb")],
        default_filetype="yaml",
        data_transform=AZURE_TRANSFORM,
    )

    assert name == str(record)
    assert isinstance(data, dict)
    jobs = data["jobs"]
    assert len(jobs) == 1
    assert set(jobs[0]) == {"job", "steps"}
    assert "${{ each target in parameters.releaseTargets }}" not in jobs[0]


def test_extensionless_record_with_force_yaml_keeps_explicit_override(tmp_path):
    record = tmp_path / "security-gate.record"
    record.write_text(AZURE_EACH_RECORD)

    name, data = _load_once(
        [open(record, "rb")],
        force_filetype="yaml",
        data_transform=AZURE_TRANSFORM,
    )

    assert name == str(record)
    assert jobs_are_unwrapped(data)


def test_stdin_stream_uses_default_filetype_and_runs_transform():
    stream = io.BytesIO(AZURE_EACH_RECORD.encode("utf-8"))

    name, data = _load_once(
        [stream],
        default_filetype="yaml",
        data_transform=AZURE_TRANSFORM,
    )

    # A bare BytesIO (no .name) is reported as <stdin> by InstanceLoader.
    assert name == "<stdin>"
    assert jobs_are_unwrapped(data)


@pytest.mark.parametrize(
    "name,default,expected",
    [
        ("security-gate.record", "json", "json"),
        ("security-gate.record", "yaml", "yaml"),
        ("security-gate.yaml", "json", "yaml"),
        ("-", "json", "json"),
        ("-", "yaml", "yaml"),
        ("<stdin>", "json", "json"),
        ("<stdin>", "yaml", "yaml"),
    ],
)
def test_format_selection_table(name, default, expected):
    assert path_to_type(name, default_type=default) == expected


def test_yaml_parse_without_transform_keeps_expression_shape():
    stream = io.BytesIO(AZURE_EACH_RECORD.encode("utf-8"))

    _name, data = _load_once([stream], default_filetype="yaml")

    # No transform selected -> identity Transform; the expression wrapper key
    # is still present on the instance the validator would receive.
    assert data["jobs"][0] == {
        "${{ each target in parameters.releaseTargets }}": [
            {
                "job": "SecurityGate",
                "steps": [{"bash": 'echo "auditing ${{ target }}"'}],
            }
        ]
    }


def test_validator_outcomes_match_transformed_vs_raw_shape():
    loader = BuiltinSchemaLoader("vendor.azure-pipelines")
    regex_impl = RegexImplementation(RegexVariantName.nonunicode)
    validator = loader.get_validator(
        "trace",
        {},
        FormatOptions(regex_impl=regex_impl),
        regex_impl,
        False,
    )

    raw = {
        "jobs": [
            {
                "${{ each target in parameters.releaseTargets }}": [
                    {"job": "SecurityGate", "steps": [{"bash": "echo hi"}]}
                ]
            }
        ]
    }
    transformed = AZURE_TRANSFORM(raw)

    assert list(validator.iter_errors(transformed)) == []
    raw_errors = list(validator.iter_errors(raw))
    assert raw_errors
    deep_paths = {e.json_path for e in raw_errors}
    assert "$" in deep_paths


def jobs_are_unwrapped(data):
    jobs = data["jobs"]
    return len(jobs) == 1 and set(jobs[0]) == {"job", "steps"}
