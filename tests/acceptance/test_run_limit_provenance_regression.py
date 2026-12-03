"""Regression for distinguishing declared run limits from fill-default values.

The release rule exercised here requires workflow authors to explicitly write
a runtime limit (``timeout-minutes``).  ``check-jsonschema --fill-defaults``
installs :func:`check_jsonschema.schema_loader.main._extend_with_default`,
whose ``properties`` hook mutates the validated instance in place.  A workflow
that omits the limit can therefore reach the same post-validation value as one
where the submitter wrote the limit themselves; inspecting the filled instance
alone cannot tell the two cases apart.

These tests observe both facts through the real validation entry point:

* observation point 1 -- the parsed original declaration, parsed with
  :class:`check_jsonschema.instance_loader.InstanceLoader` and deep-copied
  before validation (the same parse path used by ``SchemaChecker``);
* observation point 2 -- the instance after a full run of the production
  fill-defaults validator obtained via ``SchemaChecker.get_validator`` /
  ``SchemaLoader``, with ``iter_errors`` fully consumed so that every
  ``oneOf`` branch runs its default hook.

The fixture schema mirrors the shipped
``github-workflows-require-timeout`` rule: a ``oneOf`` with a standard-job
branch which is the *only* branch carrying a runtime-limit ``default`` and a
reusable-workflow branch which has none.
"""

from __future__ import annotations

import copy
import io
import pathlib
import typing as t
from dataclasses import dataclass

import pytest

from check_jsonschema.checker import SchemaChecker
from check_jsonschema.formats import FormatOptions
from check_jsonschema.instance_loader import InstanceLoader
from check_jsonschema.parsers import ParseError, ParserSet
from check_jsonschema.regex_variants import RegexImplementation, RegexVariantName
from check_jsonschema.reporter import TextReporter
from check_jsonschema.schema_loader import BuiltinSchemaLoader, SchemaLoader

HERE = pathlib.Path(__file__).resolve().parent
REGRESSION_DIR = HERE / "run_limit_regression"
SCHEMA_PATH = REGRESSION_DIR / "release_run_limits.schema.json"
WORKFLOW_DIR = REGRESSION_DIR / "workflows"
EXPLICIT_WORKFLOW = WORKFLOW_DIR / "release-explicit-limit.yml"
DEFAULTED_WORKFLOW = WORKFLOW_DIR / "release-defaulted-limit.yml"
DECISION_DIR = REGRESSION_DIR / "decisions"
EXPLICIT_DECISION = DECISION_DIR / "release-explicit-limit.decision.md"
DEFAULTED_DECISION = DECISION_DIR / "release-defaulted-limit.decision.md"

BUILTIN_REQUIRE_TIMEOUT = "github-workflows-require-timeout"
LIMIT_PATH: tuple[str, ...] = ("jobs", "release", "timeout-minutes")
REUSABLE_LIMIT_PATH: tuple[str, ...] = ("jobs", "call", "timeout-minutes")
DEFAULT_LIMIT_MINUTES = 360

REUSABLE_WORKFLOW_YAML = """\
name: release-run-limit
on:
  push:
    tags: ["v*"]
jobs:
  call:
    uses: org/release-workflows/.github/workflows/release.yml@v1
"""

NON_DEFAULT_EXPLICIT_YAML = """\
name: release-run-limit
on: push
jobs:
  release:
    runs-on: ubuntu-latest
    timeout-minutes: 90
    steps:
      - run: ./scripts/release.sh
"""

INVALID_EXPLICIT_LIMIT_YAML = """\
name: release-run-limit
on: push
jobs:
  release:
    runs-on: ubuntu-latest
    timeout-minutes: 0
    steps:
      - run: ./scripts/release.sh
"""


def path_present(doc: t.Any, path: tuple[str, ...]) -> bool:
    current = doc
    for part in path:
        if not isinstance(current, dict) or part not in current:
            return False
        current = current[part]
    return True


def path_get(doc: t.Any, path: tuple[str, ...]) -> t.Any:
    current = doc
    for part in path:
        current = current[part]
    return current


def parse_original_file(path: pathlib.Path) -> dict[str, t.Any]:
    """Parse a submitted workflow through the production InstanceLoader."""
    with path.open("rb") as handle:
        loader = InstanceLoader([handle])
        _name, data = next(loader.iter_files())
    if isinstance(data, ParseError):
        raise AssertionError(f"fixture {path} failed to parse: {data}")
    return data


def parse_yaml_text(text: str, name: str) -> dict[str, t.Any]:
    """Parse an inline workflow with the repository parser set."""
    data = ParserSet().parse_data_with_path(
        io.BytesIO(text.encode("utf-8")), name, "yaml", None
    )
    if isinstance(data, ParseError):
        raise AssertionError(f"inline workflow {name} failed to parse: {data}")
    return data


def added_leaf_paths(
    before: t.Any, after: t.Any, prefix: tuple[t.Any, ...] = ()
) -> list[tuple[t.Any, ...]]:
    """Return leaf paths present in ``after`` but absent from ``before``."""
    added: list[tuple[t.Any, ...]] = []
    if isinstance(before, dict) and isinstance(after, dict):
        for key, value in after.items():
            key_path = prefix + (key,)
            if key not in before:
                added.append(key_path)
            else:
                added.extend(added_leaf_paths(before[key], value, key_path))
    elif isinstance(before, list) and isinstance(after, list):
        for index, (before_item, after_item) in enumerate(zip(before, after)):
            added.extend(added_leaf_paths(before_item, after_item, prefix + (index,)))
    return added


@dataclass
class ProvenanceObservation:
    """The two observation points for one validation run."""

    label: str
    declared: dict[str, t.Any]
    validated: dict[str, t.Any]
    error_messages: list[str]
    fill_defaults: bool

    def declared_value(self, path: tuple[str, ...]) -> t.Any:
        return path_get(self.declared, path)

    def validated_value(self, path: tuple[str, ...]) -> t.Any:
        return path_get(self.validated, path)

    def is_submitter_declared(self, path: tuple[str, ...]) -> bool:
        """Observation point 1: the item was in the parsed submission."""
        return path_present(self.declared, path)

    def is_validator_assigned(self, path: tuple[str, ...]) -> bool:
        """The item is absent from the submission but appears after validation."""
        return (not path_present(self.declared, path)) and path_present(
            self.validated, path
        )


class ProvenanceRunner:
    """Run the production checker validator path and retain the mutated doc.

    The validator is obtained through ``SchemaChecker.get_validator`` -- the
    exact entry ``SchemaChecker._build_result`` uses -- so the default-filling
    extension under test is the shipped implementation rather than a test
    double.  Each ``observe`` call keeps a deep copy of the parsed original
    and then validates the live parsed object, matching production mutation
    semantics.
    """

    def __init__(
        self,
        schema_loader: t.Any,
        *,
        fill_defaults: bool = True,
    ) -> None:
        self._fill_defaults = fill_defaults
        regex_impl = RegexImplementation(RegexVariantName.default)
        checker = SchemaChecker(
            schema_loader,
            InstanceLoader([]),
            TextReporter(verbosity=0, stream=io.StringIO()),
            format_opts=FormatOptions(regex_impl=regex_impl),
            regex_impl=regex_impl,
            fill_defaults=fill_defaults,
        )
        self._validator = checker.get_validator("<provenance-regression-entry>", {})

    def observe(self, parsed: dict[str, t.Any], *, label: str) -> ProvenanceObservation:
        declared = copy.deepcopy(parsed)
        # Consume the generator fully: oneOf/anyOf branch side effects only
        # happen while every branch error is collected.
        error_messages = [
            error.message for error in self._validator.iter_errors(parsed)
        ]
        return ProvenanceObservation(
            label=label,
            declared=declared,
            validated=parsed,
            error_messages=error_messages,
            fill_defaults=self._fill_defaults,
        )

    def observe_file(
        self, path: pathlib.Path, *, label: str | None = None
    ) -> ProvenanceObservation:
        return self.observe(parse_original_file(path), label=label or path.name)


def observe_fixture(
    path: pathlib.Path,
    *,
    fill_defaults: bool = True,
    schema_path: pathlib.Path = SCHEMA_PATH,
) -> ProvenanceObservation:
    runner = ProvenanceRunner(
        SchemaLoader(str(schema_path)), fill_defaults=fill_defaults
    )
    return runner.observe_file(path)


# ---------------------------------------------------------------------------
# Artifact completeness: one decision record per small workflow
# ---------------------------------------------------------------------------


def test_regression_fixtures_and_decision_records_are_present() -> None:
    assert SCHEMA_PATH.is_file()
    assert EXPLICIT_WORKFLOW.is_file()
    assert DEFAULTED_WORKFLOW.is_file()
    assert EXPLICIT_DECISION.is_file()
    assert DEFAULTED_DECISION.is_file()


@pytest.mark.parametrize(
    ("decision_path", "workflow_path", "provenance_marker"),
    [
        (
            EXPLICIT_DECISION,
            EXPLICIT_WORKFLOW,
            "Provenance verdict: `submitter-declared`",
        ),
        (
            DEFAULTED_DECISION,
            DEFAULTED_WORKFLOW,
            "Provenance verdict: `validator-assigned`",
        ),
    ],
)
def test_decision_record_names_its_workflow_and_provenance_verdict(
    decision_path: pathlib.Path,
    workflow_path: pathlib.Path,
    provenance_marker: str,
) -> None:
    record = decision_path.read_text(encoding="utf-8")
    assert "决策记录" in record
    assert workflow_path.name in record
    assert provenance_marker in record
    assert SCHEMA_PATH.name in record or BUILTIN_REQUIRE_TIMEOUT in record


# ---------------------------------------------------------------------------
# Observation point 1: the parsed original declaration
# ---------------------------------------------------------------------------


def test_parsed_original_records_submitter_declared_limit() -> None:
    observation = observe_fixture(EXPLICIT_WORKFLOW)

    assert observation.error_messages == []
    assert observation.is_submitter_declared(LIMIT_PATH)
    assert observation.declared_value(LIMIT_PATH) == DEFAULT_LIMIT_MINUTES
    # The fill machinery must not rewrite a value the submitter wrote.
    assert observation.validated_value(LIMIT_PATH) == DEFAULT_LIMIT_MINUTES
    assert (
        observation.declared["jobs"]["release"]["timeout-minutes"]
        == observation.validated["jobs"]["release"]["timeout-minutes"]
    )


def test_submitter_value_different_from_default_is_preserved(
    tmp_path: pathlib.Path,
) -> None:
    workflow = tmp_path / "non-default-limit.yml"
    workflow.write_text(NON_DEFAULT_EXPLICIT_YAML, encoding="utf-8")

    observation = observe_fixture(workflow)

    assert observation.error_messages == []
    assert observation.is_submitter_declared(LIMIT_PATH)
    assert observation.declared_value(LIMIT_PATH) == 90
    assert observation.validated_value(LIMIT_PATH) == 90


# ---------------------------------------------------------------------------
# Observation point 2: the instance after the real fill-defaults entry
# ---------------------------------------------------------------------------


def test_missing_limit_absent_in_original_but_assigned_after_validation() -> None:
    observation = observe_fixture(DEFAULTED_WORKFLOW)

    assert observation.error_messages == []
    assert not observation.is_submitter_declared(LIMIT_PATH)
    assert observation.is_validator_assigned(LIMIT_PATH)
    assert observation.validated_value(LIMIT_PATH) == DEFAULT_LIMIT_MINUTES
    assert LIMIT_PATH in added_leaf_paths(observation.declared, observation.validated)


def test_without_fill_defaults_the_missing_limit_does_not_pass_the_rule() -> None:
    observation = observe_fixture(DEFAULTED_WORKFLOW, fill_defaults=False)

    assert observation.error_messages
    assert not path_present(observation.validated, LIMIT_PATH)


def test_two_workflows_identical_after_fill_but_provenance_differs() -> None:
    explicit = observe_fixture(EXPLICIT_WORKFLOW)
    defaulted = observe_fixture(DEFAULTED_WORKFLOW)

    assert explicit.error_messages == []
    assert defaulted.error_messages == []

    # At the filled-instance observation point the two run-limit items are the
    # same value -- the trap that makes the files look alike.
    assert (
        explicit.validated_value(LIMIT_PATH)
        == defaulted.validated_value(LIMIT_PATH)
        == DEFAULT_LIMIT_MINUTES
    )
    assert explicit.validated == defaulted.validated

    # At the parsed-original observation point the provenance facts are opposite.
    assert explicit.is_submitter_declared(LIMIT_PATH)
    assert not defaulted.is_submitter_declared(LIMIT_PATH)
    assert defaulted.is_validator_assigned(LIMIT_PATH)
    assert explicit.declared != defaulted.declared


# ---------------------------------------------------------------------------
# Sequential two-branch contrast through one real validation entry
# ---------------------------------------------------------------------------


def test_two_composition_branches_validated_in_sequence_contrast() -> None:
    """两分支先后验证的对照：同一真实入口连续验证分支 0/分支 1。

    直接断言台账中每一项运行限制是提交者明确声明
    (``submitter-declared``) 还是校验过程赋值 (``validator-assigned``)。
    """
    runner = ProvenanceRunner(SchemaLoader(str(SCHEMA_PATH)), fill_defaults=True)

    # Step 1 -- oneOf branch 0 (standard job), submitter wrote the limit.
    # The branch's default is identical to the declared value but never fires.
    declared_step = runner.observe_file(
        EXPLICIT_WORKFLOW, label="branch-0-standard-submitter-declared"
    )
    assert declared_step.error_messages == []
    assert declared_step.is_submitter_declared(LIMIT_PATH)
    assert not declared_step.is_validator_assigned(LIMIT_PATH)
    assert declared_step.validated_value(LIMIT_PATH) == DEFAULT_LIMIT_MINUTES

    # Step 2 -- oneOf branch 0 again, limit omitted: the ONLY default in the
    # composition lives on this branch and the matching validation assigns it.
    defaulted_step = runner.observe_file(
        DEFAULTED_WORKFLOW, label="branch-0-standard-default-assigned"
    )
    assert defaulted_step.error_messages == []
    assert not defaulted_step.is_submitter_declared(LIMIT_PATH)
    assert defaulted_step.is_validator_assigned(LIMIT_PATH)
    assert defaulted_step.validated_value(LIMIT_PATH) == DEFAULT_LIMIT_MINUTES

    # Step 3 -- oneOf branch 1 (reusable workflow call), validated after the
    # branch-0 cases on a fresh parsed instance. Branch 1 has no default; while
    # oneOf probes branch 0 the sole default hook mutates the shared job and
    # inserts 360 before branch 0 fails on its missing 'runs-on'.
    reusable_step = runner.observe(
        parse_yaml_text(REUSABLE_WORKFLOW_YAML, "branch-1-reusable-call.yml"),
        label="branch-1-reusable-call-cross-branch-fill",
    )
    assert reusable_step.error_messages == []
    assert not reusable_step.is_submitter_declared(REUSABLE_LIMIT_PATH)
    assert reusable_step.is_validator_assigned(REUSABLE_LIMIT_PATH)
    assert reusable_step.validated_value(REUSABLE_LIMIT_PATH) == (DEFAULT_LIMIT_MINUTES)

    # Direct contrast: every observed limit item ends at 360, but the ledger
    # records exactly which item the submitter declared and which the
    # validation process assigned.
    ledger = [
        (declared_step.label, LIMIT_PATH, "submitter-declared"),
        (defaulted_step.label, LIMIT_PATH, "validator-assigned"),
        (reusable_step.label, REUSABLE_LIMIT_PATH, "validator-assigned"),
    ]
    verdicts = {
        label: (
            "submitter-declared"
            if observation.is_submitter_declared(path)
            else "validator-assigned"
        )
        for (label, path, _expected), observation in zip(
            ledger, [declared_step, defaulted_step, reusable_step]
        )
    }
    assert verdicts == {label: expected for label, _path, expected in ledger}


# ---------------------------------------------------------------------------
# Real CLI entry point: exit codes preserve the existing validation results
# ---------------------------------------------------------------------------


def _run_cli(run_line: t.Callable[..., t.Any], *arguments: str) -> t.Any:
    return run_line(["check-jsonschema", *arguments])


def test_cli_explicit_workflow_passes_in_both_modes(
    run_line: t.Callable[..., t.Any],
) -> None:
    for fill_flag in ((), ("--fill-defaults",)):
        result = _run_cli(
            run_line,
            "--schemafile",
            str(SCHEMA_PATH),
            *fill_flag,
            str(EXPLICIT_WORKFLOW),
        )
        assert result.exit_code == 0, result.output + result.stderr


def test_cli_defaulted_workflow_rejected_without_fill_and_passes_with_fill(
    run_line: t.Callable[..., t.Any],
) -> None:
    without_fill = _run_cli(
        run_line, "--schemafile", str(SCHEMA_PATH), str(DEFAULTED_WORKFLOW)
    )
    assert without_fill.exit_code == 1
    assert without_fill.output + without_fill.stderr

    with_fill = _run_cli(
        run_line,
        "--schemafile",
        str(SCHEMA_PATH),
        "--fill-defaults",
        str(DEFAULTED_WORKFLOW),
    )
    assert with_fill.exit_code == 0, with_fill.output + with_fill.stderr


def test_cli_fill_defaults_assigns_in_memory_and_never_rewrites_submission(
    run_line: t.Callable[..., t.Any], tmp_path: pathlib.Path
) -> None:
    workflow = tmp_path / "submitted-defaulted.yml"
    workflow.write_text(
        DEFAULTED_WORKFLOW.read_text(encoding="utf-8"), encoding="utf-8"
    )
    original_bytes = workflow.read_bytes()

    result = _run_cli(
        run_line,
        "--fill-defaults",
        "--schemafile",
        str(SCHEMA_PATH),
        str(workflow),
    )

    assert result.exit_code == 0, result.output + result.stderr
    # The validator assigns defaults on the parsed instance only; the
    # submitter's original declaration on disk stays the provenance record.
    assert workflow.read_bytes() == original_bytes


@pytest.mark.parametrize("fill_defaults", [False, True])
def test_cli_invalid_explicit_limit_still_fails_and_is_not_replaced(
    run_line: t.Callable[..., t.Any],
    tmp_path: pathlib.Path,
    fill_defaults: bool,
) -> None:
    workflow = tmp_path / "invalid-explicit-limit.yml"
    workflow.write_text(INVALID_EXPLICIT_LIMIT_YAML, encoding="utf-8")

    arguments = ["--schemafile", str(SCHEMA_PATH)]
    if fill_defaults:
        arguments.append("--fill-defaults")
    result = _run_cli(run_line, *arguments, str(workflow))
    assert result.exit_code == 1

    observation = observe_fixture(workflow, fill_defaults=fill_defaults)
    assert observation.error_messages
    assert observation.declared_value(LIMIT_PATH) == 0
    assert observation.validated_value(LIMIT_PATH) == 0


# ---------------------------------------------------------------------------
# The same distinction holds against the repository's shipped release rule
# ---------------------------------------------------------------------------


def test_shipped_require_timeout_rule_cli_contrast(
    run_line: t.Callable[..., t.Any],
) -> None:
    explicit = _run_cli(
        run_line, "--builtin-schema", BUILTIN_REQUIRE_TIMEOUT, str(EXPLICIT_WORKFLOW)
    )
    assert explicit.exit_code == 0, explicit.output + explicit.stderr

    explicit_filled = _run_cli(
        run_line,
        "--fill-defaults",
        "--builtin-schema",
        BUILTIN_REQUIRE_TIMEOUT,
        str(EXPLICIT_WORKFLOW),
    )
    assert explicit_filled.exit_code == 0, (
        explicit_filled.output + explicit_filled.stderr
    )

    missing = _run_cli(
        run_line,
        "--builtin-schema",
        BUILTIN_REQUIRE_TIMEOUT,
        str(DEFAULTED_WORKFLOW),
    )
    assert missing.exit_code == 1

    filled = _run_cli(
        run_line,
        "--fill-defaults",
        "--builtin-schema",
        BUILTIN_REQUIRE_TIMEOUT,
        str(DEFAULTED_WORKFLOW),
    )
    assert filled.exit_code == 0, filled.output + filled.stderr


def test_shipped_require_timeout_rule_attributes_single_branch_default() -> None:
    runner = ProvenanceRunner(
        BuiltinSchemaLoader(BUILTIN_REQUIRE_TIMEOUT), fill_defaults=True
    )

    defaulted = runner.observe_file(
        DEFAULTED_WORKFLOW, label="builtin-rule-defaulted-workflow"
    )
    assert defaulted.error_messages == []
    assert not defaulted.is_submitter_declared(LIMIT_PATH)
    assert defaulted.is_validator_assigned(LIMIT_PATH)
    assert defaulted.validated_value(LIMIT_PATH) == DEFAULT_LIMIT_MINUTES

    reusable = runner.observe(
        parse_yaml_text(REUSABLE_WORKFLOW_YAML, "builtin-reusable-call.yml"),
        label="builtin-rule-reusable-call",
    )
    assert reusable.error_messages == []
    assert reusable.is_validator_assigned(REUSABLE_LIMIT_PATH)
    assert reusable.validated_value(REUSABLE_LIMIT_PATH) == DEFAULT_LIMIT_MINUTES
