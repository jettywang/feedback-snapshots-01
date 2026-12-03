"""Characterization for the custom-validator authorization consistency check.

The build-group rollout approval must verify that the custom validator class
used by the main rule is also the class which validates ``$ref`` sub-rules.
jsonschema's ``Validator.evolve`` re-selects the validator class with
``validator_for(target, default=self.__class__)``: a referenced schema which
declares a known ``$schema`` switches back to the stock draft class and drops
the custom keyword callbacks, while internal fragments and schemas without
``$schema`` keep the custom class.

This test mirrors ``drills/custom_validator`` with the repository's
``mock_module`` / ``run_line`` fixtures and keeps the finding executable in
the normal test suite.
"""

from __future__ import annotations

import json

import pytest

ROOT_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "branch_internal": {"$ref": "#/$defs/internal-rule"},
        "branch_external_same_dialect": {"$ref": "ext-same.json"},
        "branch_external_draft7": {"$ref": "ext-d7.json"},
        "branch_external_no_dialect": {"$ref": "ext-none.json"},
    },
    "required": ["title"],
    "$defs": {
        "internal-rule": {
            "type": "object",
            "properties": {"title": {"type": "string"}},
            "required": ["title"],
        }
    },
}

EXT_SAME = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {"title": {"type": "string"}},
    "required": ["title"],
}
EXT_D7 = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "object",
    "properties": {"title": {"type": "string"}},
    "required": ["title"],
}
EXT_NONE = {
    "type": "object",
    "properties": {"title": {"type": "string"}},
    "required": ["title"],
}

BAD_DOC = {
    "title": "ROOT-FORBIDDEN",
    "branch_internal": {"title": "INTERNAL-FORBIDDEN"},
    "branch_external_same_dialect": {"title": "SAME-DIALECT-FORBIDDEN"},
    "branch_external_draft7": {"title": "DRAFT7-FORBIDDEN"},
    "branch_external_no_dialect": {"title": "NO-DIALECT-FORBIDDEN"},
}

AUTHZ_MODULE = """\
import jsonschema
from jsonschema.validators import Draft202012Validator, extend


def authz_properties(validator, properties, instance, schema):
    if not validator.is_type(instance, "object"):
        return
    for property_name, subschema in properties.items():
        if property_name in instance:
            value = instance[property_name]
            if property_name == "title" and isinstance(value, str) and "FORBIDDEN" in value:
                yield jsonschema.exceptions.ValidationError(
                    f"AUTHZ_DENIED:{value}",
                    validator=validator,
                    validator_value=None,
                    instance=value,
                    schema=subschema,
                )
            yield from validator.descend(
                instance[property_name],
                subschema,
                path=property_name,
                schema_path=property_name,
            )


AuthzValidator = extend(Draft202012Validator, {"properties": authz_properties})
"""


@pytest.fixture
def topology(tmp_path, mock_module):
    mock_module("authz.py", AUTHZ_MODULE)
    (tmp_path / "root.schema.json").write_text(json.dumps(ROOT_SCHEMA))
    (tmp_path / "ext-same.json").write_text(json.dumps(EXT_SAME))
    (tmp_path / "ext-d7.json").write_text(json.dumps(EXT_D7))
    (tmp_path / "ext-none.json").write_text(json.dumps(EXT_NONE))
    doc = tmp_path / "bad.json"
    doc.write_text(json.dumps(BAD_DOC))
    return tmp_path, doc


def test_custom_authz_covers_main_internal_and_dialectless_refs(run_line, topology):
    tmp_path, doc = topology
    schema = tmp_path / "root.schema.json"

    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(schema),
            "--validator-class",
            "authz:AuthzValidator",
            str(doc),
        ]
    )

    assert result.exit_code == 1, result.stdout
    assert result.stdout.count("AUTHZ_DENIED:") == 3
    # main rule, internal fragment ref, and dialect-less external ref keep
    # the custom class and are blocked:
    assert "AUTHZ_DENIED:ROOT-FORBIDDEN" in result.stdout
    assert "AUTHZ_DENIED:INTERNAL-FORBIDDEN" in result.stdout
    assert "AUTHZ_DENIED:NO-DIALECT-FORBIDDEN" in result.stdout
    # external refs declaring a known $schema switch to stock draft classes,
    # so the custom authorization callback never runs there and these pass:
    assert "SAME-DIALECT-FORBIDDEN" not in result.stdout
    assert "DRAFT7-FORBIDDEN" not in result.stdout


def test_old_builtin_path_passes_the_same_marker_instance(run_line, topology):
    tmp_path, doc = topology
    schema = tmp_path / "root.schema.json"

    result = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(schema),
            str(doc),
        ]
    )

    # rollback baseline: without the custom class the stock schema only
    # constrains types, so every FORBIDDEN title validates and the run passes
    assert result.exit_code == 0, result.stdout
    assert "validation done" in result.stdout
    assert "AUTHZ_DENIED" not in result.stdout
