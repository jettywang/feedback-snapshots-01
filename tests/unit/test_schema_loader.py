import json
import os
import pathlib

import pytest
import responses

from check_jsonschema.formats import FormatOptions
from check_jsonschema.regex_variants import RegexImplementation, RegexVariantName
from check_jsonschema.schema_loader import SchemaLoader, SchemaParseError
from check_jsonschema.schema_loader.readers import HttpSchemaReader, LocalSchemaReader


@pytest.fixture
def in_tmp_dir(request, tmp_path):
    os.chdir(str(tmp_path))
    yield
    os.chdir(request.config.invocation_dir)


@pytest.mark.parametrize(
    "filename",
    [
        "schema.json",
        "schema.yaml",
    ],
)
def test_schemaloader_path_handling_relative_local_path(in_tmp_dir, filename):
    # ensure that the file exists so that the behavior of pathlib resolution will be
    # correct on Windows with older python versions
    # see: https://bugs.python.org/issue38671
    path = pathlib.Path("path", "to") / filename
    path.parent.mkdir(parents=True)
    path.touch()

    sl = SchemaLoader(str(path))
    assert isinstance(sl.reader, LocalSchemaReader)
    assert sl.reader.filename == os.path.abspath(str(path))
    assert str(sl.reader.path) == str(path.resolve())


@pytest.mark.parametrize(
    "filename",
    [
        "schema.yaml",
        "schema.yml",
        "https://foo.example.com/schema.yaml",
        "https://foo.example.com/schema.yml",
    ],
)
def test_schemaloader_yaml_data(tmp_path, filename):
    schema_text = """
---
"$schema": https://json-schema.org/draft/2020-12/schema
type: object
properties:
  a:
    type: object
    properties:
      b:
        type: array
        items:
          type: integer
      c:
        type: string
"""
    if filename.startswith("http"):
        responses.add("GET", filename, body=schema_text)
        path = filename
    else:
        f = tmp_path / filename
        f.write_text(schema_text)
        path = str(f)
    sl = SchemaLoader(path)
    schema = sl.get_schema()
    assert schema == {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "a": {
                "type": "object",
                "properties": {
                    "b": {"type": "array", "items": {"type": "integer"}},
                    "c": {"type": "string"},
                },
            },
        },
    }


@pytest.mark.parametrize(
    "schemafile",
    [
        "https://foo.example.com/schema.json",
        "http://foo.example.com/schema.json",
    ],
)
def test_schemaloader_remote_path(schemafile):
    sl = SchemaLoader(schemafile)
    assert isinstance(sl.reader, HttpSchemaReader)
    assert sl.reader.url == schemafile


def test_schemaloader_local_yaml_dup_anchor(tmp_path):
    f = tmp_path / "schema.yaml"
    f.write_text("""
---
"$schema": https://json-schema.org/draft/2020-12/schema
type: object
properties:
  a:
    type: object
    properties:
      b: &anchor
        type: array
        items:
          type: integer
      c: &anchor
        type: string
""")
    sl = SchemaLoader(str(f))
    schema = sl.get_schema()
    assert schema == {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "a": {
                "type": "object",
                "properties": {
                    "b": {"type": "array", "items": {"type": "integer"}},
                    "c": {"type": "string"},
                },
            },
        },
    }


def test_schemaloader_invalid_yaml_data(tmp_path):
    f = tmp_path / "foo.yaml"
    f.write_text("""\
a: {b
""")
    sl = SchemaLoader(str(f))
    with pytest.raises(SchemaParseError):
        sl.get_schema()


def _validator_for_variant(tmp_path, main_schema, instance, variant_name):
    (tmp_path / "main.json").write_text(json.dumps(main_schema))
    regex_impl = RegexImplementation(RegexVariantName(variant_name))
    loader = SchemaLoader(str(tmp_path / "main.json"))
    return loader.get_validator(
        "instance.json",
        instance,
        FormatOptions(regex_impl=regex_impl),
        regex_impl,
        False,
    )


@pytest.mark.parametrize("variant_name", ["default", "python"])
def test_pattern_in_referred_schema_keeps_selected_regex_variant(
    tmp_path, variant_name
):
    """
    A $ref target declaring its own $schema must not drop the regex overrides.

    jsonschema reselects the validator class from the subschema's dialect when
    evolving; if that reselection discarded the variant overrides, every
    referenced pattern would be evaluated in the wrong dialect.
    """
    sub_schema = {
        "$schema": "http://json-schema.org/draft-07/schema",
        "type": "object",
        "properties": {"tier": {"type": "string", "pattern": r"\bfoo\b"}},
        "required": ["tier"],
    }
    main_schema = {
        "$schema": "http://json-schema.org/draft-07/schema",
        "type": "object",
        "properties": {"service": {"$ref": "./sub.json"}},
        "required": ["service"],
    }
    (tmp_path / "sub.json").write_text(json.dumps(sub_schema))
    instance = {"service": {"tier": "éfoo"}}

    validator = _validator_for_variant(tmp_path, main_schema, instance, variant_name)
    paths = [err.json_path for err in validator.iter_errors(instance)]

    if variant_name == "default":
        # ECMAScript word boundary: 'éfoo' matches
        assert paths == []
    else:
        # Python word boundary: 'éfoo' does not match
        assert paths == ["$.service.tier"]


@pytest.mark.parametrize("variant_name", ["default", "python"])
def test_route_key_audit_uses_selected_regex_variant(tmp_path, variant_name):
    """
    The additionalProperties audit of route keys must use the selected dialect.

    ``patternProperties`` is judged through the regex implementation, but the
    extra-key audit used to call jsonschema's own helper, which always uses
    Python's ``re``.  The two sites here share the same pattern string but must
    still decide independently.
    """
    route_schema = {
        "$schema": "http://json-schema.org/draft-07/schema",
        "type": "object",
        "patternProperties": {r"\bfoo\b": {"type": "string"}},
        "additionalProperties": False,
    }
    main_schema = {
        "$schema": "http://json-schema.org/draft-07/schema",
        "type": "object",
        "properties": {"routes": {"$ref": "./route_policy.json"}},
        "required": ["routes"],
    }
    (tmp_path / "route_policy.json").write_text(json.dumps(route_schema))
    instance = {"routes": {"éfoo": "on"}}

    validator = _validator_for_variant(tmp_path, main_schema, instance, variant_name)
    paths = [err.json_path for err in validator.iter_errors(instance)]

    if variant_name == "default":
        # ECMAScript word boundary accepts the key, so it is not an extra
        assert paths == []
    else:
        # Python word boundary rejects it, so the audit reports the key
        assert paths == ["$.routes"]
