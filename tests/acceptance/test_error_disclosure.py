from __future__ import annotations

import json
import pathlib
import pytest

from check_jsonschema.disclosure import REDACTED

HERE = pathlib.Path(__file__).parent
FIXTURES = HERE.parent / "example-files" / "disclosure"


def _run_shared(run_line, *extra: str, outformat: str = "TEXT"):
    args = ["check-jsonschema"]
    if outformat != "TEXT":
        args += ["-o", outformat]
    args += [
        "--schemafile",
        str(FIXTURES / "schema.json"),
        str(FIXTURES / "instance.json"),
        str(FIXTURES / "broken.yaml"),
    ]
    args += list(extra)
    return run_line(args)


def test_shared_json_hides_internal_but_keeps_public_duplicate(run_line):
    res = _run_shared(run_line, outformat="json")
    assert res.exit_code == 1
    report = json.loads(res.stdout)

    errors = report["errors"]
    assert len(errors) == 2
    parent = [e for e in errors if e["has_sub_errors"]][0]
    required = [e for e in errors if not e["has_sub_errors"]][0]

    # Same locations and rules are kept for both parent and child.
    assert parent["path"] == "$"
    assert parent["rule"] == "anyOf"
    assert parent["schema_path"] == "$.anyOf"
    assert required["path"] == "$"
    assert required["rule"] == "required"

    # The public value with the same demo text is still readable.
    assert "DEMO-VALUE" in parent["message"]
    # The internal field with the same demo text is hidden.
    assert REDACTED in parent["message"]
    assert "'token': 'DEMO-VALUE'" not in parent["message"]

    assert parent["redacted"] is True
    assert parent["best_deep_match"]["path"] == "$.internal.token"
    assert parent["best_deep_match"]["redacted"] is True
    assert parent["best_deep_match"]["rule"] == "pattern"
    assert REDACTED in parent["best_deep_match"]["message"]

    # parse interruption summary keeps rule + position, and no source text.
    parse = report["parse_errors"][0]
    assert parse["filename"].endswith("broken.yaml")
    assert parse["rule"] == "yaml"
    assert parse["location"]
    assert "DEMO-VALUE" not in parse["detail"]
    assert "unterminated" not in parse["detail"]


def test_shared_text_hides_internal_but_keeps_public_duplicate(run_line):
    res = _run_shared(run_line)
    assert res.exit_code == 1
    out = res.stdout

    assert "DEMO-VALUE" in out  # public field still visible
    assert "'token': 'DEMO-VALUE'" not in out
    assert REDACTED in out

    # rules and positions are present in the human output
    assert "anyOf @" in out
    assert "$.anyOf" in out
    assert "$.internal.token" in out
    assert "required @ $.required" in out

    # parse interruption has a rule and position, no source snippet
    assert "rule=yaml" in out
    assert "at line" in out
    assert "unterminated" not in out


def test_internal_diagnostics_keep_full_tree(run_line):
    res = _run_shared(run_line, "--internal-diagnostics")
    assert res.exit_code == 1
    # shared output on stdout stays sanitized
    assert "'token': 'DEMO-VALUE'" not in res.stdout
    assert REDACTED in res.stdout

    diagnostic = json.loads(res.stderr)
    validation_errors = diagnostic["validation_errors"]
    assert len(validation_errors) == 1
    (parent_entries,) = validation_errors.values()
    raw_messages = [entry["message"] for entry in parent_entries]
    assert any("DEMO-VALUE" in m for m in raw_messages)
    # the complete tree retains internal raw values
    any_tree = parent_entries[0]
    assert any_tree["instance"]["internal"]["token"] == "DEMO-VALUE"


def test_internal_diagnostics_only_with_flag(run_line):
    res = _run_shared(run_line)
    assert res.stderr == "" or "DEMO-VALUE" not in res.stderr


@pytest.mark.parametrize("outformat", ["TEXT", "JSON"])
def test_public_and_internal_fields_with_same_value_are_distinguished(
    run_line, outformat
):
    res = _run_shared(run_line, outformat=outformat)
    assert res.exit_code == 1
    out = res.stdout

    # The shared side must never contain the internal path's raw value.
    if outformat == "JSON":
        report = json.loads(out)
        values: list[str] = []
        for entry in report["errors"]:
            values.append(entry["message"])
            for key in ("best_match", "best_deep_match"):
                if key in entry:
                    values.append(entry[key]["message"])
        joiner = "\n".join(values)
    else:
        joiner = out

    assert "'DEMO-VALUE' does not match" in joiner
    assert "'<redacted>' does not match" in joiner
    assert "DEMO-VALUE" in joiner
    if outformat == "JSON":
        paths = [
            item["path"]
            for entry in report["errors"]
            for key in ("best_match", "best_deep_match")
            if key in entry
            for item in [entry[key]]
        ]
        assert "$.internal.token" in paths
