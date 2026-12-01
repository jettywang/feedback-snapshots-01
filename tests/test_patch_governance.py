import importlib.util
import sys
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).parents[1] / "examples" / "patch_governance.py"


def load_example():
    spec = importlib.util.spec_from_file_location("patch_governance", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def governance():
    return load_example().build_example()


def test_name_only_rows_are_retained_but_not_assets(governance):
    stats = governance.stats()
    assert stats["raw_observations"] == 5
    assert stats["name_only_rows"] == 2
    assert stats["asset_occurrences"] == 3
    assert len(stats["asset_coordinates"]) == 2


def test_ecosystem_validation_blocks_asset_entry():
    example = load_example()
    governance = example.Governance()
    observation = example.Observation(
        seq=1,
        batch=1,
        source="scan",
        name="widget",
        ecosystem="maven",
        version="1.0.0",
    )

    governance.ingest(observation)
    assert governance.canonical(observation) is None
    assert governance.stats()["invalid_rows"] == 1


def test_asset_keys_are_ecosystem_scoped(governance):
    stats = governance.stats()
    assert stats["asset_coordinates"] == [
        "pkg:npm/alpha-sdk@4.0.0",
        "pkg:pypi/alpha-sdk@2.1.0",
    ]
    assert stats["name_collisions"] == {"alpha-sdk": ["npm", "pypi"]}
    assert stats["source_missing_occurrences"] == 1


def test_gate_binds_only_exact_purl(governance):
    example = load_example()
    decisions = {
        install.ref: governance.decide(install)
        for install in [
            example.Install(
                "I-1", "pkg:pypi/alpha-sdk@2.1.0?repository_url=https://pypi.org/simple"
            ),
            example.Install(
                "I-2", "pkg:npm/alpha-sdk@4.0.0?repository_url=https://registry.npmjs.org"
            ),
            example.Install("I-3", "pkg:pypi/alpha-sdk@2.1.0"),
            example.Install(
                "I-4", "pkg:pypi/alpha-sdk@2.1.0?repository_url=https://mirror.example/pypi"
            ),
            example.Install(
                "I-5", "pkg:npm/alpha-sdk@2.1.0?repository_url=https://registry.npmjs.org"
            ),
        ]
    }

    assert decisions["I-1"].state.value == "verified"
    assert decisions["I-1"].approval_ref == "PA-101"
    assert decisions["I-2"].state.value == "verified"
    assert decisions["I-2"].approval_ref == "PA-202"
    assert decisions["I-3"].state.value == "unverified"
    assert decisions["I-3"].reason == "source credential missing"
    assert decisions["I-4"].state.value == "mismatch"
    assert decisions["I-5"].state.value == "unverified"
    assert "only under 'pypi'" in decisions["I-5"].reason


def test_revocation_retracts_only_bound_approval(governance):
    stats_before = governance.stats()
    assert stats_before["active_approvals"] == ["PA-101", "PA-202"]

    revoked = governance.revoke_source("cred:pypi:scan-1128")

    assert [approval.ref for approval in revoked] == ["PA-101"]
    assert governance.approvals["PA-101"].revoked_reason
    assert governance.approvals["PA-202"].revoked_reason is None

    stats_after = governance.stats()
    assert stats_after["active_approvals"] == ["PA-202"]
    assert stats_after["revoked_approvals"] == ["PA-101"]
    assert stats_after["raw_observations"] == stats_before["raw_observations"]
    assert stats_after["asset_coordinates"] == stats_before["asset_coordinates"]
    assert len(governance.observations) == 5

    decision = governance.decide(
        load_example().Install(
            "I-1", "pkg:pypi/alpha-sdk@2.1.0?repository_url=https://pypi.org/simple"
        )
    )
    assert decision.state.value == "unverified"
    assert decision.reason == "approval retracted: PA-101"
