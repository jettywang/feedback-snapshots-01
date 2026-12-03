from __future__ import annotations

import json

import click
import pytest

from check_jsonschema.input_labels import (
    InputLabelPlan,
    canonical_source,
    parse_label_spec,
)


def test_parse_label_spec():
    assert parse_label_spec("/tmp/a/config.json=approval-a") == (
        "/tmp/a/config.json",
        "approval-a",
    )
    assert parse_label_spec("-=piped") == ("-", "piped")
    assert parse_label_spec("  rel/c.json = public label  ") == (
        "rel/c.json",
        "public label",
    )


@pytest.mark.parametrize("spec", ["no-equals", "=label", "source=", ""])
def test_parse_label_spec_rejects_bad_shape(spec):
    with pytest.raises(click.UsageError):
        parse_label_spec(spec)


def test_plan_matches_exact_and_canonical_sources(tmp_path):
    source = tmp_path / "approval-a" / "config.json"
    source.parent.mkdir(parents=True)
    source.write_text("{}")

    plan = InputLabelPlan.from_options([f"{source}=label-a"])

    identity = plan.identity_for(str(source), 0)
    assert identity.public == "label-a"
    assert identity.labeled is True
    assert identity.source == str(source)

    # a differently-spelled but equivalent path still binds to the label
    rel_spelling = str(source.relative_to(tmp_path))
    identity_rel = plan.identity_for(str(tmp_path / rel_spelling), 1)
    assert identity_rel.public == "label-a"


def test_plan_binds_same_basename_to_distinct_labels(tmp_path):
    first = tmp_path / "approval-alpha" / "config.json"
    second = tmp_path / "approval-beta" / "config.json"
    first.parent.mkdir()
    second.parent.mkdir()

    plan = InputLabelPlan.from_options([f"{first}=alpha-label", f"{second}=beta-label"])

    alpha = plan.identity_for(str(first), 0)
    beta = plan.identity_for(str(second), 1)
    assert alpha.public == "alpha-label"
    assert beta.public == "beta-label"
    assert alpha.source != beta.source
    assert alpha.public != beta.public


def test_stdin_gets_label_and_stable_default_identity():
    plan = InputLabelPlan.from_options(["-=pipe-label"])
    labeled_stdin = plan.identity_for("-", 2, is_stdin=True)
    assert labeled_stdin.public == "pipe-label"
    assert labeled_stdin.is_stdin is True

    default_plan = InputLabelPlan()
    default_stdin = default_plan.identity_for("-", 0, is_stdin=True)
    assert default_stdin.public == "<stdin>"
    assert default_stdin.labeled is False


@pytest.mark.parametrize("stdin_key", ["-", "stdin", "<stdin>"])
def test_stdin_label_accepts_alias_keys(stdin_key):
    plan = InputLabelPlan.from_options([f"{stdin_key}=pipe-label"])
    assert plan.identity_for("-", 0, is_stdin=True).public == "pipe-label"


def test_labels_file_json_mapping(tmp_path):
    labels_file = tmp_path / "labels.json"
    labels_file.write_text(json.dumps({str(tmp_path / "a.json"): "label-a", "-": "pipe"}))
    plan = InputLabelPlan.from_options(labels_file=str(labels_file))
    assert plan.identity_for(str(tmp_path / "a.json"), 0).public == "label-a"
    assert plan.identity_for("-", 1, is_stdin=True).public == "pipe"


def test_labels_file_list_entries(tmp_path):
    labels_file = tmp_path / "labels.yaml"
    labels_file.write_text(
        "- source: /x/config.json\n  label: x-label\n"
        "- source: '-'\n  label: pipe-label\n"
    )
    plan = InputLabelPlan.from_options(labels_file=str(labels_file))
    assert plan.identity_for("/x/config.json", 0).public == "x-label"
    assert plan.identity_for("-", 1, is_stdin=True).public == "pipe-label"


def test_missing_labels_file_raises_usage_error(tmp_path):
    with pytest.raises(click.UsageError):
        InputLabelPlan.from_options(labels_file=str(tmp_path / "nope.json"))


def test_duplicate_public_labels_rejected():
    plan = InputLabelPlan.from_options(["/a/config.json=same", "/b/config.json=same"])
    identities = [
        plan.identity_for("/a/config.json", 0),
        plan.identity_for("/b/config.json", 1),
    ]
    with pytest.raises(click.UsageError, match="Duplicate public input label"):
        plan.validate_unique(identities)


def test_unique_labels_pass_validation():
    plan = InputLabelPlan.from_options(["/a/config.json=a", "/b/config.json=b", "-=pipe"])
    identities = [
        plan.identity_for("/a/config.json", 0),
        plan.identity_for("/b/config.json", 1),
        plan.identity_for("-", 2, is_stdin=True),
    ]
    plan.validate_unique(identities)


def test_canonical_source_stdin():
    assert canonical_source("-") == "-"
    assert canonical_source("<stdin>") == "-"
