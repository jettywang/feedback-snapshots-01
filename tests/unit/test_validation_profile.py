from __future__ import annotations

import json

import jsonschema

from check_jsonschema.formats import FormatOptions, make_format_checker
from check_jsonschema.regex_variants import RegexImplementation, RegexVariantName
from check_jsonschema.schema_loader.main import _extend_with_pattern_implementation
from check_jsonschema.validation_profile import (
    CUSTOM_NOT_RUN_STATE,
    SELECTION_BUILTIN,
    SELECTION_CUSTOM,
    build_profile,
    render_custom_validator_failure,
)


def _custom_properties(validator, properties, instance, schema):  # noqa: ANN001
    yield from validator.descend(instance, schema)


CustomValidator = jsonschema.validators.extend(
    jsonschema.Draft202012Validator,
    {"properties": _custom_properties},
)


def _build(
    *,
    requested_class=None,
    schema=None,
    fill_defaults=False,
    disabled_formats=(),
):
    schema = schema or {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
    }
    regex_impl = RegexImplementation(RegexVariantName.default)
    format_opts = FormatOptions(
        regex_impl=regex_impl,
        enabled=True,
        disabled_formats=tuple(disabled_formats),
    )
    format_checker = make_format_checker(
        format_opts, schema.get("$schema") if isinstance(schema, dict) else None
    )
    effective = _extend_with_pattern_implementation(
        requested_class or jsonschema.Draft202012Validator, regex_impl
    )
    return build_profile(
        schema_mode="filepath",
        schema_path="schema.json",
        schema=schema,
        requested_class=requested_class,
        effective_class=effective,
        format_opts=format_opts,
        regex_impl=regex_impl,
        format_checker=format_checker,
        fill_defaults=fill_defaults,
        requested_spec=(
            "tests.unit.test_validation_profile:CustomValidator"
            if requested_class is not None
            else None
        ),
    )


def test_custom_profile_records_selection_and_callbacks():
    profile = _build(requested_class=CustomValidator)

    assert profile.selection == SELECTION_CUSTOM
    assert profile.requested_validator == (
        "tests.unit.test_validation_profile:CustomValidator"
    )
    assert profile.dialect_uri == ("https://json-schema.org/draft/2020-12/schema")
    assert profile.dialect_validator.endswith("Draft202012Validator")
    assert "pattern-keywords:default" in profile.adaptation_wrappers

    keywords = {entry["keyword"]: entry for entry in profile.keyword_extensions}
    assert "properties" in keywords
    assert (
        "test_validation_profile._custom_properties"
        in keywords["properties"]["callable"]
    )
    assert keywords["properties"]["origin"] == "custom validator class"
    assert "pattern" in keywords
    assert keywords["pattern"]["origin"] == "check-jsonschema adaptation"

    formats = {entry["format"]: entry for entry in profile.format_checks}
    assert formats["date-time"]["callable"].endswith("rfc3339.validate")
    assert formats["time"]["callable"].endswith("iso8601_time.validate")
    assert formats["regex"]["callable"].endswith("check_format")

    text = profile.render_text()
    assert "check-jsonschema validation selection:" in text
    assert "validator_selection: custom-class" in text
    assert "rule=properties callback=" in text
    assert "format=date-time check=" in text

    # the profile must be JSON-serializable for evidence/reporting
    json.dumps(profile.to_dict(), ensure_ascii=False)


def test_builtin_profile_uses_dialect_selection():
    profile = _build()

    assert profile.selection == SELECTION_BUILTIN
    assert profile.requested_validator is None
    assert profile.dialect_validator.endswith("Draft202012Validator")
    assert not any(
        entry["origin"] == "custom validator class"
        for entry in profile.keyword_extensions
    )
    assert "validator_selection: builtin-dialect" in profile.render_text()


def test_profile_without_schema_dialect_reports_none():
    profile = _build(schema={"type": "object"})

    assert profile.dialect_uri is None
    assert profile.dialect_validator.endswith("Draft202012Validator")
    assert "(not declared" in profile.render_text()


def test_profile_respects_disabled_formats():
    profile = _build(disabled_formats=("email", "uuid"))

    assert profile.disabled_formats == ("email", "uuid")
    formats = {entry["format"] for entry in profile.format_checks}
    assert "email" not in formats
    assert "uuid" not in formats
    assert "date-time" in formats


def test_disabled_format_checker_has_no_checks():
    regex_impl = RegexImplementation(RegexVariantName.default)
    format_opts = FormatOptions(regex_impl=regex_impl, enabled=False)
    format_checker = make_format_checker(format_opts)
    effective = _extend_with_pattern_implementation(
        jsonschema.Draft202012Validator, regex_impl
    )
    profile = build_profile(
        schema_mode="filepath",
        schema_path="schema.json",
        schema={"type": "object"},
        requested_class=None,
        effective_class=effective,
        format_opts=format_opts,
        regex_impl=regex_impl,
        format_checker=format_checker,
        fill_defaults=False,
    )

    assert profile.formats_enabled is False
    assert profile.format_checks == ()
    assert "format_checks: none" in profile.render_text()


def test_failure_marker_distinguishes_not_run():
    marker = render_custom_validator_failure(
        specifier="foo:Broken",
        phase="validator-build",
        error=TypeError("no VALIDATORS"),
    )

    assert f"state={CUSTOM_NOT_RUN_STATE}" in marker
    assert "validator=foo:Broken" in marker
    assert "TypeError: no VALIDATORS" in marker
    assert "did not run" in marker
    assert "fall back to the built-in validator" in marker
