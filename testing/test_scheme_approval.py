"""Tests for the scheme entry-point approval gate.

Two synthetic vendors ship the *same* entry-point names.  The fixture below
builds them as ``dist-info`` directories plus plain code directories, so the
whole scenario is local and needs neither a package index nor a real install.
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest
from vcs_versioning_workspace import scheme_approval as gate
from vcs_versioning_workspace.scheme_approval import (
    AllowRule,
    ApprovedScheme,
    SchemeApprovalError,
)

VERSION_GROUP = "setuptools_scm.version_scheme"
LOCAL_GROUP = "setuptools_scm.local_scheme"
SHARED_VERSION_NAME = "shared-version"
SHARED_LOCAL_NAME = "shared-local"

VENDOR_MODULES = ("vendor_alpha_scheme", "vendor_beta_scheme")


def _write_vendor(
    root: Path,
    *,
    distribution: str,
    module: str,
    version_result: str,
    local_result: str,
) -> None:
    info = root / f"{distribution}-1.0.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {distribution}\nVersion: 1.0\n",
        encoding="utf-8",
    )
    (info / "entry_points.txt").write_text(
        f"[{VERSION_GROUP}]\n"
        f"{SHARED_VERSION_NAME} = {module}:version_scheme\n"
        f"[{LOCAL_GROUP}]\n"
        f"{SHARED_LOCAL_NAME} = {module}:local_scheme\n",
        encoding="utf-8",
    )
    code = root / "code"
    code.mkdir(exist_ok=True)
    (code / "__init__.py").write_text("", encoding="utf-8")
    (code / f"{module}.py").write_text(
        "load_count = 0\n"
        "call_count = 0\n"
        "load_count += 1\n"
        "def version_scheme(version):\n"
        "    global call_count\n"
        "    call_count += 1\n"
        f"    return {version_result!r}\n"
        "def local_scheme(version):\n"
        "    global call_count\n"
        "    call_count += 1\n"
        f"    return {local_result!r}\n",
        encoding="utf-8",
    )


@pytest.fixture()
def vendor_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "metadata"
    _write_vendor(
        root,
        distribution="vendor-alpha",
        module="vendor_alpha_scheme",
        version_result="1.2.3.dev4",
        local_result="+local-alpha",
    )
    _write_vendor(
        root,
        distribution="vendor-beta",
        module="vendor_beta_scheme",
        version_result="1.2.3.dev4",
        local_result="+local-alpha",
    )
    monkeypatch.syspath_prepend(str(root / "code"))
    for module_name in VENDOR_MODULES:
        monkeypatch.delitem(sys.modules, module_name, raising=False)
    return root


def _rule(distribution: str, *, group: str = VERSION_GROUP) -> AllowRule:
    name = SHARED_VERSION_NAME if group == VERSION_GROUP else SHARED_LOCAL_NAME
    return AllowRule(group=group, name=name, distribution=distribution)


def _counter(module_name: str):
    return importlib.import_module(module_name)


def test_listing_reads_metadata_without_importing(vendor_env: Path) -> None:
    candidates = gate.list_candidates(search_path=[str(vendor_env)])

    assert len(candidates) == 4
    for module_name in VENDOR_MODULES:
        assert module_name not in sys.modules

    by_key = {(item.group, item.name, item.distribution): item for item in candidates}
    alpha = by_key[(VERSION_GROUP, SHARED_VERSION_NAME, "vendor-alpha")]
    assert alpha.value == "vendor_alpha_scheme:version_scheme"
    assert alpha.module == "vendor_alpha_scheme"
    assert alpha.attr == "version_scheme"


def test_collisions_are_reported_not_silently_picked(vendor_env: Path) -> None:
    candidates = gate.find_candidates(
        VERSION_GROUP, SHARED_VERSION_NAME, search_path=[str(vendor_env)]
    )
    assert len(candidates) == 2
    assert {item.distribution for item in candidates} == {
        "vendor-alpha",
        "vendor-beta",
    }
    assert gate._collisions(candidates) == [(VERSION_GROUP, SHARED_VERSION_NAME)]


def test_approve_picks_pinned_distribution(vendor_env: Path) -> None:
    approved = gate.approve(_rule("vendor-beta"), search_path=[str(vendor_env)])

    assert isinstance(approved, ApprovedScheme)
    assert approved.candidate.distribution == "vendor-beta"
    assert "vendor_beta_scheme" not in sys.modules


def test_approval_is_stable_when_enumeration_order_flips(
    vendor_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_distributions = gate.im.distributions

    def reversed_distributions(*, path: list[str] | None = None):
        return reversed(list(real_distributions(path=path)))

    monkeypatch.setattr(gate.im, "distributions", reversed_distributions)

    approved = gate.approve(_rule("vendor-alpha"), search_path=[str(vendor_env)])
    assert approved.candidate.distribution == "vendor-alpha"


def test_identical_versions_still_identify_the_source(vendor_env: Path) -> None:
    approved_alpha, fn_alpha = gate.load_approved(
        _rule("vendor-alpha"), search_path=[str(vendor_env)]
    )
    approved_beta, fn_beta = gate.load_approved(
        _rule("vendor-beta"), search_path=[str(vendor_env)]
    )
    alpha = _counter("vendor_alpha_scheme")
    beta = _counter("vendor_beta_scheme")

    assert fn_alpha(None) == fn_beta(None) == "1.2.3.dev4"
    assert approved_alpha.candidate.distribution == "vendor-alpha"
    assert approved_beta.candidate.distribution == "vendor-beta"
    assert alpha.call_count == 1
    assert beta.call_count == 1
    assert alpha.load_count == 1
    assert beta.load_count == 1


def test_load_and_call_counts_are_separate(vendor_env: Path) -> None:
    _, fn = gate.load_approved(
        _rule("vendor-alpha", group=LOCAL_GROUP), search_path=[str(vendor_env)]
    )
    alpha = _counter("vendor_alpha_scheme")

    assert alpha.load_count == 1
    assert alpha.call_count == 0
    assert fn(None) == "+local-alpha"
    assert fn(None) == "+local-alpha"
    assert alpha.call_count == 2
    assert alpha.load_count == 1


def test_missing_allowed_object_is_locatable(vendor_env: Path) -> None:
    rule = _rule("vendor-gamma")
    with pytest.raises(SchemeApprovalError) as excinfo:
        gate.approve(rule, search_path=[str(vendor_env)])

    error = excinfo.value
    assert "no allowed scheme entry point found" in error.reason
    rendered = str(error)
    assert "vendor-gamma" in rendered
    assert "vendor-alpha" in rendered
    assert "vendor-beta" in rendered
    assert "vendor_alpha_scheme:version_scheme" in rendered


def test_ambiguous_allow_rule_is_rejected(vendor_env: Path) -> None:
    rule = _rule("vendor-alpha")
    second_info = vendor_env / "vendor-alpha-2.0.dist-info"
    second_info.mkdir()
    (second_info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: vendor-alpha\nVersion: 2.0\n",
        encoding="utf-8",
    )
    (second_info / "entry_points.txt").write_text(
        f"[{VERSION_GROUP}]\n"
        f"{SHARED_VERSION_NAME} = vendor_alpha_scheme:version_scheme\n",
        encoding="utf-8",
    )

    with pytest.raises(SchemeApprovalError, match="not unique"):
        gate.approve(rule, search_path=[str(vendor_env)])
    assert "vendor_alpha_scheme" not in sys.modules


def test_resolve_build_completes_before_any_import(vendor_env: Path) -> None:
    rules = [
        _rule("vendor-alpha"),
        _rule("vendor-beta", group=LOCAL_GROUP),
    ]
    approved = gate.resolve_build(
        rules, search_path=[str(vendor_env)], enforce_no_import=True
    )

    assert len(approved) == 2
    for module_name in VENDOR_MODULES:
        assert module_name not in sys.modules

    functions = [item.load() for item in approved]
    assert all(callable(fn) for fn in functions)
    assert "vendor_alpha_scheme" in sys.modules
    assert "vendor_beta_scheme" in sys.modules


def test_builtin_scheme_remains_approved(vendor_env: Path) -> None:
    rule = AllowRule(
        group=VERSION_GROUP,
        name="guess-next-dev",
        distribution="vcs-versioning",
    )
    approved, fn = gate.load_approved(rule, search_path=[str(vendor_env), *sys.path])
    assert approved.candidate.value.endswith(":guess_next_dev_version")
    assert callable(fn)


def test_duplicate_allow_rules_are_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate allow rules"):
        gate.parse_allow(
            [
                f"{VERSION_GROUP}:{SHARED_VERSION_NAME}:vendor-alpha",
                f"{VERSION_GROUP}:{SHARED_VERSION_NAME}:vendor-beta",
            ]
        )


def test_allow_file_roundtrip(tmp_path: Path, vendor_env: Path) -> None:
    allow_file = tmp_path / "allow.json"
    allow_file.write_text(
        json.dumps(
            {
                "allow": [
                    {
                        "group": VERSION_GROUP,
                        "name": SHARED_VERSION_NAME,
                        "distribution": "vendor-alpha",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    rules = gate.parse_allow_file(allow_file)
    approved = gate.resolve_build(rules, search_path=[str(vendor_env)])
    assert approved[0].candidate.distribution == "vendor-alpha"


def test_cli_list_and_collision_exit_code(
    vendor_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = gate.main(
        ["--metadata-path", str(vendor_env), "list", "--fail-on-collision"]
    )
    output = capsys.readouterr()
    assert exit_code == 2
    assert "collisions" in output.out
    assert "vendor-alpha" in output.out


def test_cli_build_approves_then_loads(vendor_env: Path) -> None:
    exit_code = gate.main(
        [
            "--metadata-path",
            str(vendor_env),
            "build",
            "--allow",
            f"{VERSION_GROUP}:{SHARED_VERSION_NAME}:vendor-beta",
            "--json",
        ]
    )
    assert exit_code == 0
    assert "vendor_beta_scheme" not in sys.modules


def test_cli_build_load_happens_only_after_approval(vendor_env: Path) -> None:
    exit_code = gate.main(
        [
            "--metadata-path",
            str(vendor_env),
            "build",
            "--allow",
            f"{VERSION_GROUP}:{SHARED_VERSION_NAME}:vendor-alpha",
            "--load",
        ]
    )
    assert exit_code == 0
    alpha = _counter("vendor_alpha_scheme")
    assert alpha.load_count == 1
    assert alpha.call_count == 0


def test_cli_build_without_rules_is_usage_error(vendor_env: Path) -> None:
    with pytest.raises(SystemExit):
        gate.main(["--metadata-path", str(vendor_env), "build"])


def test_cli_build_rejects_unknown_distribution(vendor_env: Path) -> None:
    exit_code = gate.main(
        [
            "--metadata-path",
            str(vendor_env),
            "build",
            "--allow",
            f"{VERSION_GROUP}:{SHARED_VERSION_NAME}:vendor-gamma",
        ]
    )
    assert exit_code == 3
    assert "vendor_alpha_scheme" not in sys.modules
