import json

import pytest

SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {"title": {"type": "string"}},
    "required": ["title"],
}
INSTANCE = {"title": "hello"}

VALIDATOR_MODULE = """\
import jsonschema

MyValidator = jsonschema.validators.extend(
    jsonschema.validators.Draft202012Validator,
    {},
)
"""

BROKEN_MODULE = """\
class BrokenValidator:
    # resolves as a class but has no jsonschema validator surface
    pass
"""


@pytest.fixture(autouse=True)
def _mock_validator_modules(mock_module):
    mock_module("foo.py", VALIDATOR_MODULE)
    mock_module("broken.py", BROKEN_MODULE)


def _write_fixtures(tmp_path):
    schema = tmp_path / "schema.json"
    schema.write_text(json.dumps(SCHEMA))
    doc = tmp_path / "instance.json"
    doc.write_text(json.dumps(INSTANCE))
    return schema, doc


def test_explain_reports_custom_selection(run_line, tmp_path):
    schema, doc = _write_fixtures(tmp_path)
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(schema),
            "--validator-class",
            "foo:MyValidator",
            "--explain-validation",
            str(doc),
        ]
    )
    assert result.exit_code == 0, result.output
    assert "check-jsonschema validation selection:" in result.stderr
    assert "validator_selection: custom-class" in result.stderr
    # the raw '<package>:<class>' specifier survives jsonschema.extend()
    assert "validator_requested: foo:MyValidator" in result.stderr
    assert "dialect_uri: https://json-schema.org/draft/2020-12/schema" in result.stderr
    assert "rule=pattern callback=check_jsonschema.regex_variants" in result.stderr
    assert (
        "format=date-time check=check_jsonschema.formats.implementations"
        in result.stderr
    )
    assert "ok -- validation done" in result.stdout


def test_explain_reports_builtin_dialect_without_custom_class(run_line, tmp_path):
    schema, doc = _write_fixtures(tmp_path)
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(schema),
            "--explain-validation",
            str(doc),
        ]
    )
    assert result.exit_code == 0, result.output
    assert "validator_selection: builtin-dialect" in result.stderr
    assert (
        "dialect_validator: jsonschema.validators.Draft202012Validator" in result.stderr
    )
    assert "validator_requested" not in result.stderr


def test_explain_flag_is_opt_in(run_line, tmp_path):
    schema, doc = _write_fixtures(tmp_path)
    result = run_line(["check-jsonschema", "--schemafile", str(schema), str(doc)])
    assert result.exit_code == 0
    assert "validation selection" not in result.stderr


def test_custom_validator_build_failure_logs_not_run_marker(run_line, tmp_path):
    schema, doc = _write_fixtures(tmp_path)
    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(schema),
            "--validator-class",
            "broken:BrokenValidator",
            str(doc),
        ]
    )
    assert result.exit_code == 1
    assert "state=custom-validation-not-run" in result.stderr
    assert "validator=broken:BrokenValidator" in result.stderr
    assert "The custom validator did not run" in result.stderr
    assert "Error: Unexpected Error building schema validator" in result.stderr
    assert "validation done" not in result.stdout
