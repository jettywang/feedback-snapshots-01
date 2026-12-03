"""
Regression tests for regex-variant scope.

Two cloud baselines ("old cluster" and "new cluster") constrain the same set of
production entry config files, but they use different regex conventions for
route names.  Two rules are involved:

* a ``pattern`` on a *field value*, in the main schema, and
* an ``additionalProperties`` audit of *route-key names*, whose
  ``patternProperties`` come from a local ``$ref`` target.

Each site must be judged by the pattern actually used at that site and by the
dialect actually selected for that site.  These tests pin the expected verdict
at each site independently, then show that files validated under one variant
never borrow the other variant's matching behavior.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

import pytest
import regress

# --- regex conventions used by the two baselines ----------------------------

# ECMAScript word boundaries treat an accented leading character as a non-word
# character, so 'éfoo' matches.  Python's ``\b`` treats it as a word character.
ECMA_BOUNDARY_PATTERN = r"\bfoo\b"
# Python's ``\w`` accepts non-ASCII letters, so 'é' matches; ECMAScript's does
# not (and regress rejects it).
PYTHON_WORD_PATTERN = r"^\w+$"

ROUTE_REF_FILENAME = "route_policy.json"


# --- schemas ----------------------------------------------------------------


def _main_schema(field_pattern: str) -> dict:
    """The deployment schema: one field-value rule and one ref'ed key rule."""
    return {
        "$schema": "http://json-schema.org/draft-07/schema",
        "type": "object",
        "properties": {
            "service": {
                "type": "object",
                "properties": {
                    "tier": {"type": "string", "pattern": field_pattern},
                },
                "required": ["tier"],
            },
            "routes": {"$ref": f"./{ROUTE_REF_FILENAME}"},
        },
        "required": ["service", "routes"],
    }


def _route_policy_schema(key_pattern: str) -> dict:
    """The locally-referenced rule which audits extra route-key names."""
    return {
        "$schema": "http://json-schema.org/draft-07/schema",
        "type": "object",
        "patternProperties": {key_pattern: {"type": "string"}},
        "additionalProperties": False,
    }


@dataclass(frozen=True)
class Bundle:
    """A normal deployment config plus the rules it is checked against."""

    name: str
    field_pattern: str
    field_value: str
    route_key: str
    route_key_pattern: str

    @property
    def instance(self) -> dict:
        return {
            "service": {"tier": self.field_value},
            "routes": {self.route_key: "on"},
        }


# A is valid under the ECMAScript baseline and invalid under Python.
# B is the mirror image: valid under Python and invalid under ECMAScript.
# Both are ordinary configs; neither is malformed.
CONFIG_A = Bundle(
    name="config-a",
    field_pattern=ECMA_BOUNDARY_PATTERN,
    field_value="éfoo",
    route_key="éfoo",
    route_key_pattern=ECMA_BOUNDARY_PATTERN,
)
CONFIG_B = Bundle(
    name="config-b",
    field_pattern=PYTHON_WORD_PATTERN,
    field_value="é",
    route_key="é",
    route_key_pattern=PYTHON_WORD_PATTERN,
)

# Valid under both conventions; it must always pass preflight.
CONFIG_LEGIT = Bundle(
    name="config-legit",
    field_pattern=ECMA_BOUNDARY_PATTERN,
    field_value="foo",
    route_key="foo",
    route_key_pattern=ECMA_BOUNDARY_PATTERN,
)


# --- helpers ----------------------------------------------------------------


def _write_bundle(tmp_path, bundle: Bundle) -> tuple[str, str]:
    schema_path = tmp_path / f"{bundle.name}.schema.json"
    instance_path = tmp_path / f"{bundle.name}.instance.json"
    schema_path.write_text(json.dumps(_main_schema(bundle.field_pattern)))
    instance_path.write_text(json.dumps(bundle.instance))
    return str(schema_path), str(instance_path)


def _install_route_policy(tmp_path, key_pattern: str) -> None:
    """Write (or replace) the local reference used by the route rules."""
    (tmp_path / ROUTE_REF_FILENAME).write_text(
        json.dumps(_route_policy_schema(key_pattern))
    )


def _run_config(run_line, schema_path, instance_path, variant):
    args = ["check-jsonschema", "--output-format", "json"]
    if variant != "default":
        args += ["--regex-variant", variant]
    args += ["--schemafile", schema_path, instance_path]
    result = run_line(args)
    assert result.stdout.strip().startswith("{"), result.output
    report = json.loads(result.stdout)
    assert report["status"] in ("ok", "fail")
    return result, report


def _error_paths(report: dict) -> list[str]:
    return [error["path"] for error in report["errors"]]


def _matches(pattern: str, value: str, variant: str) -> bool:
    """What one validation site must decide for its own pattern and dialect."""
    if variant == "python":
        return re.search(pattern, value) is not None
    try:
        if variant == "nonunicode":
            compiled = regress.Regex(pattern)
        else:
            compiled = regress.Regex(pattern, flags="u")
    except regress.RegressError:
        return False
    return compiled.find(value) is not None


def _expected_paths(bundle: Bundle, variant: str) -> list[str]:
    """
    Build the expected error paths site-by-site.

    The field rule uses the main schema's pattern; the key audit uses the
    local reference's pattern.  They are the same string here, which is the
    exact trap this regression guards against: the verdicts still must be
    derived independently, not borrowed.
    """
    paths = []
    if not _matches(bundle.field_pattern, bundle.field_value, variant):
        paths.append("$.service.tier")
    if not _matches(bundle.route_key_pattern, bundle.route_key, variant):
        paths.append("$.routes")
    return paths


# --- per-site expectations --------------------------------------------------


@pytest.mark.parametrize("bundle", [CONFIG_A, CONFIG_B], ids=["A", "B"])
@pytest.mark.parametrize("variant", ["default", "python"])
def test_each_site_uses_its_own_pattern_and_dialect(run_line, tmp_path, bundle, variant):
    """Each normal config is accepted or rejected at each site on its own terms."""
    schema_path, instance_path = _write_bundle(tmp_path, bundle)
    _install_route_policy(tmp_path, bundle.route_key_pattern)

    result, report = _run_config(run_line, schema_path, instance_path, variant)

    expected_paths = _expected_paths(bundle, variant)
    assert _error_paths(report) == expected_paths, result.output
    assert result.exit_code == (1 if expected_paths else 0), result.output

    for error in report["errors"]:
        if error["path"] == "$.service.tier":
            # the field rule reports the main schema's pattern verbatim
            assert repr(bundle.field_pattern) in error["message"]
        elif error["path"] == "$.routes":
            # the key audit reports the referenced pattern verbatim
            assert repr(bundle.route_key_pattern) in error["message"]
            assert "not match any of the regexes" in error["message"]


@pytest.mark.parametrize("variant", ["default", "python"])
def test_no_cross_cluster_borrowing_across_a_b_a(run_line, tmp_path, variant):
    """
    Run A, B, then A again, swapping one local reference version mid-way.

    Every step is decided by the rule and dialect local to that step.  A file
    that passed or failed earlier must not inherit that outcome.
    """
    schema_a, instance_a = _write_bundle(tmp_path, CONFIG_A)
    schema_b, instance_b = _write_bundle(tmp_path, CONFIG_B)

    # step 1: A against the old-cluster reference (version 1)
    _install_route_policy(tmp_path, CONFIG_A.route_key_pattern)
    result_a1, report_a1 = _run_config(run_line, schema_a, instance_a, variant)
    expected_a = _expected_paths(CONFIG_A, variant)
    assert _error_paths(report_a1) == expected_a, result_a1.output

    # step 2: B against the new-cluster reference (version 2 swapped in)
    _install_route_policy(tmp_path, CONFIG_B.route_key_pattern)
    result_b, report_b = _run_config(run_line, schema_b, instance_b, variant)
    expected_b = _expected_paths(CONFIG_B, variant)
    assert _error_paths(report_b) == expected_b, result_b.output

    # step 3: A again, with the reference swapped back to version 1
    _install_route_policy(tmp_path, CONFIG_A.route_key_pattern)
    result_a2, report_a2 = _run_config(run_line, schema_a, instance_a, variant)
    assert _error_paths(report_a2) == expected_a, result_a2.output

    # re-running A reproduces the first result exactly, not the middle one
    assert result_a2.exit_code == result_a1.exit_code
    assert report_a2 == report_a1

    # A never borrows B's verdict at either site
    assert _error_paths(report_a2) != _error_paths(report_b)
    # B's verdict comes from B's local rules
    assert _error_paths(report_b) == expected_b


@pytest.mark.parametrize("variant", ["default", "python", "nonunicode"])
def test_valid_config_still_passes_preflight(run_line, tmp_path, variant):
    """A config valid under either convention still reaches deployment preflight."""
    schema_path, instance_path = _write_bundle(tmp_path, CONFIG_LEGIT)
    _install_route_policy(tmp_path, CONFIG_LEGIT.route_key_pattern)

    result, report = _run_config(run_line, schema_path, instance_path, variant)
    assert report["status"] == "ok", result.output
    assert report["errors"] == []
    assert result.exit_code == 0


@pytest.mark.parametrize("variant", ["default", "python"])
def test_sites_with_opposite_patterns_do_not_share_a_verdict(
    run_line, tmp_path, variant
):
    """
    The two sites carry different patterns and must reach opposite verdicts.

    The field rule is the Python-style pattern and the route-key audit is the
    ECMAScript-style pattern. Each one is judged by its own pattern under the
    selected dialect, so the failure lands on a different site per variant.
    """
    main_schema = {
        "$schema": "http://json-schema.org/draft-07/schema",
        "type": "object",
        "properties": {
            "service": {
                "type": "object",
                "properties": {
                    "tier": {"type": "string", "pattern": PYTHON_WORD_PATTERN},
                },
                "required": ["tier"],
            },
            "routes": {"$ref": f"./{ROUTE_REF_FILENAME}"},
        },
        "required": ["service", "routes"],
    }
    instance = {"service": {"tier": "é"}, "routes": {"éfoo": "on"}}
    schema_path = tmp_path / "opposite.schema.json"
    instance_path = tmp_path / "opposite.instance.json"
    schema_path.write_text(json.dumps(main_schema))
    instance_path.write_text(json.dumps(instance))
    _install_route_policy(tmp_path, ECMA_BOUNDARY_PATTERN)

    result, report = _run_config(run_line, str(schema_path), str(instance_path), variant)

    if variant == "default":
        # ECMAScript: 'é' fails the Python-style field pattern, but 'éfoo'
        # satisfies the ECMAScript key pattern.
        assert _error_paths(report) == ["$.service.tier"], result.output
    else:
        # Python: 'é' satisfies the field pattern, but 'éfoo' fails the
        # ECMAScript-style key pattern.
        assert _error_paths(report) == ["$.routes"], result.output
    assert result.exit_code == 1


# --- shared compiled-expression stand-in --------------------------------


@pytest.fixture
def shared_compiled_expression(monkeypatch):
    """
    Model a cache shared across clusters.

    The route-key audit reuses one compiled expression per pattern string,
    compiled under the dialect that first saw it.  Here the "old cluster" warms
    the cache in ECMAScript (``default``) mode, then the "new cluster" runs in
    Python mode but still matches with the ECMAScript expression.

    The returned ledger maps each pattern to the dialect that actually compiled
    it, so a test can name the rule that wrongly took effect.
    """
    import check_jsonschema.schema_loader.main as loader_main

    ledger: dict[str, str] = {}

    def find(instance, schema, regex_impl):
        properties = schema.get("properties", {})
        patterns = schema.get("patternProperties", {})
        for property_name in instance:
            if property_name in properties:
                continue
            if any(
                _matches(pattern, property_name, ledger.setdefault(pattern, "default"))
                for pattern in patterns
            ):
                continue
            yield property_name

    monkeypatch.setattr(loader_main, "_find_additional_properties", find)
    return ledger


def test_shared_expression_stand_in_locates_the_wrongly_effective_rule(
    run_line, tmp_path, shared_compiled_expression
):
    """
    With a cluster-shared, variant-blind expression, the route-key audit no
    longer follows the selected dialect.  The test names the rule that took
    effect, and a legitimate config still passes preflight.
    """
    _install_route_policy(tmp_path, CONFIG_A.route_key_pattern)

    # Old cluster warms the shared expression in ECMAScript mode.
    legit_schema, legit_instance = _write_bundle(tmp_path, CONFIG_LEGIT)
    result_warm, report_warm = _run_config(
        run_line, legit_schema, legit_instance, "default"
    )
    assert report_warm["status"] == "ok", result_warm.output
    assert shared_compiled_expression[CONFIG_A.route_key_pattern] == "default"

    # New cluster runs the same pattern in Python mode.  The field rule is
    # judged correctly, but the key audit borrowed the warmed expression.
    schema_path, instance_path = _write_bundle(tmp_path, CONFIG_A)
    result, report = _run_config(run_line, schema_path, instance_path, "python")
    assert _error_paths(report) == ["$.service.tier"], result.output

    # The wrongly-effective rule is the one cached as ECMAScript.
    assert shared_compiled_expression[CONFIG_A.route_key_pattern] == "default"
    assert _expected_paths(CONFIG_A, "python") == ["$.service.tier", "$.routes"]

    # A legitimate config still clears preflight through the stand-in.
    result_ok, report_ok = _run_config(
        run_line, legit_schema, legit_instance, "python"
    )
    assert report_ok["status"] == "ok", result_ok.output
    assert result_ok.exit_code == 0
