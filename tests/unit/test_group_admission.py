"""Unit tests for the per-group update admission engine.

These tests exercise the side-effect-free analysis/decision API in
``pipenv.routines.group_admission``: the three-way group classification
(requested / impacted / cosmetic-only), target-interpreter marker
projection, candidate-digest binding, approval merging and report
rendering.  The end-to-end offline graph cycle lives in
``tests/unit/test_group_admission_scenario.py`` and
``examples/group_admission_demo/``.
"""

import json
from types import SimpleNamespace

import pytest

from pipenv.routines.context import AdmissionOptions, RoutineContext
from pipenv.routines.group_admission import (
    BLOCKED_EXIT_CODE,
    CHANGE_COSMETIC,
    CLASS_COSMETIC,
    CLASS_IMPACTED,
    CLASS_REQUESTED,
    CLASS_UNCHANGED,
    TargetEnvironment,
    admission_options_from_args,
    build_admission_report,
    build_approval_set,
    candidate_digest,
    canonical_group,
    coerce_targets,
    evaluate_decision,
    normalize_marker,
    parse_target_spec,
    render_admission_report,
    report_to_dict,
    requested_groups_from_ctx,
    split_group_list,
)

# ---------------------------------------------------------------------------
# Group / marker normalization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("develop", "develop"),
        ("dev-packages", "develop"),
        ("Dev_Packages", "develop"),
        ("packages", "default"),
        ("default", "default"),
        ("test", "test"),
        ("docs", "docs"),
        (None, None),
    ],
)
def test_canonical_group_aliases(raw, expected):
    assert canonical_group(raw) == expected


def test_split_group_list_accepts_csv_and_repeats():
    assert split_group_list("develop, default") == ["develop", "default"]
    assert split_group_list(["develop", "default dev"]) == ["develop", "default"]
    assert split_group_list(["dev-packages"]) == ["develop"]
    assert split_group_list(None) == []


@pytest.mark.parametrize(
    "raw,canonical",
    [
        ("python_version >= '3.12'", 'python_version >= "3.12"'),
        ('python_version>="3.12"', 'python_version >= "3.12"'),
        ("python_version < '3.12' and sys_platform == 'linux'",
         'python_version < "3.12" and sys_platform == "linux"'),
    ],
)
def test_normalize_marker_canonicalizes_quotes_and_spacing(raw, canonical):
    assert normalize_marker(raw) == canonical


def test_parse_target_spec_forms():
    target = parse_target_spec("deploy-py311:python_version=3.11,sys_platform=linux")
    assert target.name == "deploy-py311"
    assert target.markers == {"python_version": "3.11", "sys_platform": "linux"}
    bare = parse_target_spec("deploy-canary")
    assert bare.name == "deploy-canary"
    assert bare.markers == {}


def test_coerce_targets_accepts_mappings_and_strings():
    targets = coerce_targets(
        [
            {"name": "a", "markers": {"python_version": "3.11"}},
            "b:python_version=3.13",
            TargetEnvironment("c"),
            {"name": "a", "markers": {"python_version": "3.11"}},  # dedup
        ]
    )
    assert [t.name for t in targets] == ["a", "b", "c"]


# ---------------------------------------------------------------------------
# Classification: requested / impacted / cosmetic
# ---------------------------------------------------------------------------


def _locks():
    baseline = {
        "default": {
            "deployapp": {"version": "==1.0.0", "hashes": ["sha256:app1"]},
            "sharedlib": {"version": "==1.4.2", "hashes": ["sha256:shared1"]},
        },
        "develop": {
            "devtool": {"version": "==1.0.0", "hashes": ["sha256:dev1"]},
            "sharedlib": {"version": "==1.4.2", "hashes": ["sha256:shared1"]},
        },
        "test": {"testrunner": {"version": "==1.0.0"}},
    }
    candidate = {
        "default": {
            "deployapp": {"version": "==1.0.0", "hashes": ["sha256:app1"]},
            "sharedlib": {"version": "==2.0.0", "hashes": ["sha256:shared2"]},
        },
        "develop": {
            "devtool": {"version": "==2.0.0", "hashes": ["sha256:dev2"]},
            "sharedlib": {"version": "==2.0.0", "hashes": ["sha256:shared2"]},
        },
        "test": {"testrunner": {"version": "==1.0.0"}},
    }
    return baseline, candidate


def test_report_classifies_requested_and_impacted_groups():
    baseline, candidate = _locks()
    report = build_admission_report(
        baseline, candidate, requested_groups=["develop"]
    )
    by_group = {g.group: g for g in report.groups}

    assert by_group["develop"].classification == CLASS_REQUESTED
    assert by_group["develop"].requested is True
    assert {c.name for c in by_group["develop"].substantive_changes} == {
        "devtool",
        "sharedlib",
    }

    assert by_group["default"].classification == CLASS_IMPACTED
    assert by_group["default"].requested is False
    assert {c.name for c in by_group["default"].substantive_changes} == {"sharedlib"}

    assert by_group["test"].classification == CLASS_UNCHANGED
    assert report.required_groups == ["default", "develop"]
    assert report.impacted_groups == ["default"]


def test_order_only_group_is_cosmetic():
    baseline = {"default": {"b": {"version": "==1.0.0"}, "a": {"version": "==1.0.0"}}}
    candidate = {"default": {"a": {"version": "==1.0.0"}, "b": {"version": "==1.0.0"}}}
    report = build_admission_report(baseline, candidate, requested_groups=["default"])
    group = report.group("default")
    assert group.classification == CLASS_COSMETIC
    assert group.order_changed is True
    assert "package-key-order" in group.cosmetic_reasons
    assert report.required_groups == []


def test_entry_key_order_only_is_cosmetic():
    """Same mapping/values, only the serialized key order inside an entry differs."""
    baseline = {"default": {"six": {"version": "==1.16.0", "hashes": ["sha256:a"]}}}
    candidate = {"default": {"six": {"hashes": ["sha256:a"], "version": "==1.16.0"}}}
    report = build_admission_report(baseline, candidate)
    change = report.group("default").changes[0]
    assert change.status == "identical"
    assert change.classification == CHANGE_COSMETIC
    assert "entry-key-order" in change.cosmetic_reasons
    assert report.required_groups == []


def test_hash_list_order_only_is_cosmetic():
    baseline = {"default": {"pkg": {"version": "==1.0.0", "hashes": ["sha256:a", "sha256:b"]}}}
    candidate = {"default": {"pkg": {"version": "==1.0.0", "hashes": ["sha256:b", "sha256:a"]}}}
    report = build_admission_report(baseline, candidate)
    change = report.group("default").changes[0]
    assert change.classification == CHANGE_COSMETIC
    assert "hashes-order" in change.cosmetic_reasons
    assert report.required_groups == []


def test_marker_quote_rewrite_is_cosmetic():
    baseline = {"default": {"six": {"version": "==1.16.0", "markers": "python_version >= '3.8'"}}}
    candidate = {"default": {"six": {"version": "==1.16.0", "markers": 'python_version>="3.8"'}}}
    report = build_admission_report(baseline, candidate)
    change = report.group("default").changes[0]
    assert change.classification == CHANGE_COSMETIC
    assert "marker-representation" in change.cosmetic_reasons
    assert report.required_groups == []


def test_marker_condition_edit_neutral_across_targets_is_cosmetic():
    """The sibling-task trap: widening a marker bound does not change the
    effective requirement on either supplied interpreter."""
    baseline = {"shared": {"six": {"version": "==1.16.0", "markers": "python_version < '3.12'"}}}
    candidate = {"shared": {"six": {"version": "==1.16.0", "markers": "python_version < '3.13'"}}}
    targets = [
        {"name": "build-py311", "markers": {"python_version": "3.11"}},
        {"name": "release-py313", "markers": {"python_version": "3.13"}},
    ]
    report = build_admission_report(baseline, candidate, targets=targets)
    group = report.group("shared")
    assert group.classification == CLASS_COSMETIC
    change = group.changes[0]
    assert change.classification == CHANGE_COSMETIC
    assert "marker-condition-no-effect-on-targets" in change.cosmetic_reasons
    assert change.applies_to == []
    assert report.required_groups == []


def test_marker_gated_version_bump_annotates_only_matching_deployment():
    baseline = {"default": {"sharedlib": {"version": "==1.4.2"}}}
    candidate = {
        "default": {
            "sharedlib": {
                "version": "==2.0.0",
                "markers": "python_version >= '3.12'",
                "hashes": ["sha256:2"],
            }
        }
    }
    targets = [
        {"name": "deploy-py311", "markers": {"python_version": "3.11"}},
        {"name": "deploy-py312", "markers": {"python_version": "3.12"}},
    ]
    report = build_admission_report(baseline, candidate, targets=targets)
    change = report.group("default").substantive_changes[0]
    assert change.classification == "substantive"
    assert change.applies_to == ["deploy-py312"]
    assert change.target_effects["deploy-py311"]["marker_gated"] is True
    assert report.group("default").affected_targets == ["deploy-py312"]


def test_added_and_removed_packages_are_substantive():
    report = build_admission_report(
        {"default": {"old": {"version": "==1.0"}}},
        {"default": {"new": {"version": "==2.0"}}},
    )
    names = {c.name: c.status for c in report.group("default").changes}
    assert names["old"] == "removed"
    assert names["new"] == "added"
    assert set(report.required_groups) == {"default"}


def test_digest_is_stable_and_ignores_meta_and_key_order():
    lock_a = {"_meta": {"hash": {"sha256": "x"}}, "default": {"b": {"version": "==2"}, "a": {"version": "==1"}}}
    lock_b = {"_meta": {"hash": {"sha256": "different"}}, "default": {"a": {"version": "==1"}, "b": {"version": "==2"}}}
    assert candidate_digest(lock_a) == candidate_digest(lock_b)
    lock_c = dict(lock_b)
    lock_c["default"] = {"a": {"version": "==9"}}
    assert candidate_digest(lock_c) != candidate_digest(lock_b)


def test_report_dict_is_json_serializable():
    baseline, candidate = _locks()
    report = build_admission_report(baseline, candidate, requested_groups=["develop"])
    payload = report_to_dict(report)
    text = json.dumps(payload, ensure_ascii=False)
    assert "default" in text and "sharedlib" in text
    assert payload["schema"].startswith("pipenv-group-admission/")


def test_render_report_contains_stable_tokens_and_sources():
    baseline, candidate = _locks()
    report = build_admission_report(
        baseline, candidate,
        requested_groups=["develop"],
        targets=[{"name": "deploy-py312", "markers": {"python_version": "3.12"}}],
    )
    approval = build_approval_set(cli_groups=["develop"])
    decision = evaluate_decision(report, approval)
    text = render_admission_report(report, decision)
    assert "GROUP develop" in text
    assert "REQUESTED" in text
    assert "GROUP default" in text
    assert "NOT REQUESTED" in text
    assert "BLOCKED" in text
    assert "default" in decision.missing_groups


def test_blocked_exit_code_is_stable_ci_contract():
    # CI scripts branch on this code; keep it stable.
    assert BLOCKED_EXIT_CODE == 3


# ---------------------------------------------------------------------------
# Approval set + decision
# ---------------------------------------------------------------------------


def test_decision_ready_once_all_required_groups_approved():
    baseline, candidate = _locks()
    report = build_admission_report(baseline, candidate, requested_groups=["develop"])

    blocked = evaluate_decision(report, build_approval_set(cli_groups=["develop"]))
    assert blocked.ready is False
    assert blocked.missing_groups == ["default"]

    ready = evaluate_decision(
        report, build_approval_set(cli_groups=["develop", "default"])
    )
    assert ready.ready is True
    assert ready.missing_groups == []
    assert set(ready.approved_groups) == {"default", "develop"}


def test_approval_file_binds_candidate_digest(tmp_path):
    baseline, candidate = _locks()
    report = build_admission_report(baseline, candidate, requested_groups=["develop"])
    approval_file = tmp_path / "approval.json"
    approval_file.write_text(
        json.dumps(
            {
                "approved_groups": ["develop", "default"],
                "candidate_digest": report.candidate_digest,
                "approver": "ci-bot",
            }
        ),
        encoding="utf-8",
    )
    approval = build_approval_set(admission_file=approval_file)
    assert approval.groups == frozenset({"develop", "default"})
    assert approval.candidate_digest == report.candidate_digest
    decision = evaluate_decision(report, approval)
    assert decision.ready is True
    assert decision.digest_matches is True


def test_digest_mismatch_blocks_even_with_all_groups_approved(tmp_path):
    baseline, candidate = _locks()
    report = build_admission_report(baseline, candidate)
    approval_file = tmp_path / "approval.json"
    approval_file.write_text(
        json.dumps({"approved_groups": ["default", "develop"], "candidate_digest": "sha256:deadbeef"}),
        encoding="utf-8",
    )
    approval = build_approval_set(admission_file=approval_file)
    decision = evaluate_decision(report, approval)
    assert decision.ready is False
    assert decision.digest_bound is True
    assert decision.digest_matches is False
    assert any("different candidate digest" in reason for reason in decision.reasons)


def test_approval_file_accepts_minimal_groups_shape(tmp_path):
    approval_file = tmp_path / "a.json"
    approval_file.write_text(json.dumps({"groups": ["dev-packages"]}), encoding="utf-8")
    approval = build_approval_set(admission_file=approval_file)
    assert approval.groups == frozenset({"develop"})


# ---------------------------------------------------------------------------
# CLI option bridging + context request derivation
# ---------------------------------------------------------------------------


def _args(**overrides):
    base = {
        "admission_plan": False,
        "admission_json": False,
        "require_admission": False,
        "admit_groups": None,
        "admission_file": None,
        "target_envs": None,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def test_admission_options_none_when_flag_absent(monkeypatch):
    monkeypatch.delenv("PIPENV_GROUP_ADMISSION", raising=False)
    monkeypatch.delenv("PIPENV_UPDATE_GROUP_ADMISSION", raising=False)
    monkeypatch.delenv("PIPENV_ADMIT_GROUPS", raising=False)
    assert admission_options_from_args(_args()) is None


def test_admission_options_from_cli_flags(monkeypatch):
    monkeypatch.delenv("PIPENV_ADMIT_GROUPS", raising=False)
    options = admission_options_from_args(
        _args(
            admission_plan=True,
            admission_json=True,
            admit_groups=["develop"],
            target_envs=["deploy-py311:python_version=3.11"],
        )
    )
    assert options is not None
    assert options.enabled is True
    assert options.plan_only is True
    assert options.json_output is True
    assert options.admit_groups == ("develop",)
    assert options.target_specs == ("deploy-py311:python_version=3.11",)


def test_admission_options_from_env(monkeypatch):
    monkeypatch.setenv("PIPENV_ADMIT_GROUPS", "develop,default")
    options = admission_options_from_args(_args())
    assert options is not None
    assert options.admit_groups == ("develop", "default")


def test_admission_options_env_enable_without_groups(monkeypatch):
    monkeypatch.setenv("PIPENV_GROUP_ADMISSION", "1")
    monkeypatch.delenv("PIPENV_ADMIT_GROUPS", raising=False)
    options = admission_options_from_args(_args())
    assert options is not None and options.enabled is True
    assert options.admit_groups == ()


def test_requested_groups_from_ctx_default_and_dev():
    assert requested_groups_from_ctx(RoutineContext.from_cli()) == ["default"]
    assert requested_groups_from_ctx(RoutineContext.from_cli(dev=True)) == [
        "default",
        "develop",
    ]
    ctx = RoutineContext.from_cli(categories=["develop"])
    assert requested_groups_from_ctx(ctx) == ["develop"]
    ctx2 = RoutineContext.from_cli(categories=["dev-packages", "test"])
    assert requested_groups_from_ctx(ctx2) == ["develop", "test"]


def test_admission_options_carried_on_context():
    options = AdmissionOptions(enabled=True, admit_groups=("develop",))
    ctx = RoutineContext.from_cli(categories=["develop"], admission=options)
    assert ctx.admission is options


# ---------------------------------------------------------------------------
# CLI glue: cmd_update builds the admission context from parsed args
# ---------------------------------------------------------------------------


def _parse_update_args(argv):
    from pipenv.cli.options import build_parser

    parser = build_parser()
    args, _remaining = parser.parse_known_args(["update", *argv])
    return args


def test_cmd_update_propagates_admission_context(monkeypatch):
    from pipenv.cli.command import cmd_update
    from pipenv.cli.options import build_state

    monkeypatch.delenv("PIPENV_ADMIT_GROUPS", raising=False)
    monkeypatch.delenv("PIPENV_GROUP_ADMISSION", raising=False)
    captured = {}

    def fake_do_update(project, ctx):
        captured["ctx"] = ctx

    monkeypatch.setattr("pipenv.routines.update.do_update", fake_do_update)

    args = _parse_update_args(
        ["--categories", "develop", "--admission-plan", "--admit-group", "develop"]
    )
    state = build_state(args)
    cmd_update(args, state)

    ctx = captured["ctx"]
    assert ctx is not None
    assert ctx.admission is not None
    assert ctx.admission.enabled is True
    assert ctx.admission.plan_only is True
    assert ctx.admission.admit_groups == ("develop",)
    # The requested selection still reaches the context unchanged.
    assert list(ctx.package_selection.categories) == ["develop"]


def test_cmd_update_without_admission_keeps_legacy_context(monkeypatch):
    from pipenv.cli.command import cmd_update
    from pipenv.cli.options import build_state

    monkeypatch.delenv("PIPENV_ADMIT_GROUPS", raising=False)
    monkeypatch.delenv("PIPENV_GROUP_ADMISSION", raising=False)
    monkeypatch.delenv("PIPENV_UPDATE_GROUP_ADMISSION", raising=False)
    captured = {}

    def fake_do_update(project, ctx):
        captured["ctx"] = ctx

    monkeypatch.setattr("pipenv.routines.update.do_update", fake_do_update)

    args = _parse_update_args(["--categories", "develop"])
    state = build_state(args)
    cmd_update(args, state)

    assert captured["ctx"].admission is None


# ---------------------------------------------------------------------------
# CLI emission: JSON on stdout, markup-safe text, stable block exit
# ---------------------------------------------------------------------------


def _blocked_run_result():
    from pipenv.routines.group_admission import AdmissionRunResult

    baseline, candidate = _locks()
    report = build_admission_report(baseline, candidate, requested_groups=["develop"])
    approval = build_approval_set(cli_groups=["develop"])
    decision = evaluate_decision(report, approval)
    return AdmissionRunResult(
        status="blocked",
        report=report,
        decision=decision,
        candidate=candidate,
        approval=approval,
    )


def test_emit_blocked_json_is_parseable_on_stdout_and_exits_3(capsys):
    from pipenv.routines.group_admission import emit_admission_result

    options = SimpleNamespace(json_output=True)
    with pytest.raises(SystemExit) as excinfo:
        emit_admission_result(_blocked_run_result(), options)
    assert excinfo.value.code == BLOCKED_EXIT_CODE
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["decision"]["ready"] is False
    assert payload["decision"]["missing_groups"] == ["default"]
    assert payload["schema"].startswith("pipenv-group-admission/")


def test_emit_planned_text_keeps_literal_brackets(capsys):
    from pipenv.routines.group_admission import AdmissionRunResult, emit_admission_result

    baseline, candidate = _locks()
    report = build_admission_report(baseline, candidate, requested_groups=["develop"])
    approval = build_approval_set(cli_groups=["develop", "default"])
    decision = evaluate_decision(report, approval)
    result = AdmissionRunResult(
        status="planned", report=report, decision=decision,
        candidate=candidate, approval=approval,
    )
    emit_admission_result(result, SimpleNamespace(json_output=False))
    out = capsys.readouterr().out
    assert "[fields: hashes, version]" in out or "[fields: version]" in out
    assert "GROUP default" in out
