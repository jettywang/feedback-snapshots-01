# Copyright 2026 The Sigstore Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import datetime

import pytest

from release_preflight.pkigen import generate_orphan_key, generate_pair
from release_preflight.preflight import (
    EXIT_COMPAT,
    EXIT_MISSING,
    ApprovalError,
    CompatibilityError,
    MissingMaterialError,
    StateError,
    Store,
    main,
)

EXPIRY = datetime.datetime(2027, 12, 4, tzinfo=datetime.UTC)
KINDS = ("signer_config", "issuer_cert", "issuer_key", "root_cert")


def _make_store(tmp_path) -> Store:
    store = Store.open(tmp_path / "state")
    store.init()
    store.generate_approval_key()
    return store


def _intake_full(store: Store, label: str, materials: dict, version: str) -> None:
    for kind in KINDS:
        store.intake(label, kind, materials[kind], version)


def _approve(store: Store, label: str) -> None:
    store.approve(label, approver="oncall", expires_at=EXPIRY)


@pytest.fixture
def store(tmp_path):
    return _make_store(tmp_path)


@pytest.fixture
def materials(tmp_path):
    return {
        "v1": generate_pair(tmp_path / "v1", "1.0.0"),
        "v2": generate_pair(tmp_path / "v2", "2.0.0"),
    }


def test_half_pair_holds_and_keeps_current(store, materials):
    _intake_full(store, "v1", materials["v1"], "1.0.0")
    _approve(store, "v1")
    store.promote("v1")
    baseline = store.status()["current_pair_id"]

    store.intake("v2", "signer_config", materials["v2"]["signer_config"], "2.0.0")
    report = store.preflight("v2")

    assert report.decision == "HOLD"
    assert report.complete is False
    assert report.missing == ["issuer_cert", "issuer_key", "root_cert"]
    assert store.status()["current_pair_id"] == baseline

    with pytest.raises(MissingMaterialError):
        store.promote("v2")
    assert store.status()["current_pair_id"] == baseline


def test_full_pair_promotes_and_records_versions(store, materials):
    _intake_full(store, "v1", materials["v1"], "1.0.0")
    _approve(store, "v1")
    report = store.preflight("v1")

    assert report.decision == "READY"
    assert report.approval_verified is True
    assert all(check["status"] == "pass" for check in report.checks)

    store.promote("v1")
    provenance = store.provenance()
    assert provenance["source"] == "candidate/v1"
    assert set(provenance["versions"]) == set(KINDS)
    assert all(item["version"] == "1.0.0" for item in provenance["versions"].values())
    assert provenance["audit_chain_intact"] is True


def test_unapproved_complete_pair_blocks_promotion(store, materials):
    _intake_full(store, "v1", materials["v1"], "1.0.0")
    _approve(store, "v1")
    store.promote("v1")
    baseline = store.status()["current_pair_id"]

    _intake_full(store, "v2", materials["v2"], "2.0.0")
    report = store.preflight("v2")

    assert report.decision == "HOLD"
    assert report.approval_verified is False
    with pytest.raises(ApprovalError):
        store.promote("v2")
    assert store.status()["current_pair_id"] == baseline


def test_mismatched_issuer_key_is_incompatible(store, materials, tmp_path):
    orphan = generate_orphan_key(tmp_path / "orphan", "bad")
    _intake_full(store, "v1", materials["v1"], "1.0.0")
    _approve(store, "v1")
    store.promote("v1")
    baseline = store.status()["current_pair_id"]

    _intake_full(store, "bad", materials["v2"], "2.0.0")
    store.intake("bad", "issuer_key", orphan, "2.0.0-bad")
    _approve(store, "bad")
    report = store.preflight("bad")

    assert report.decision == "HOLD"
    failed = [check for check in report.checks if check["status"] == "fail"]
    assert failed and failed[0]["check"] == "cryptographic_compatibility"
    with pytest.raises(CompatibilityError):
        store.promote("bad")
    assert store.status()["current_pair_id"] == baseline


def test_expired_approval_rejected(store, materials):
    _intake_full(store, "v1", materials["v1"], "1.0.0")
    store.approve(
        "v1",
        approver="oncall",
        expires_at=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
    )
    with pytest.raises(ApprovalError):
        store.verify_approval("v1")
    with pytest.raises(ApprovalError):
        store.promote("v1")


def test_rollback_restores_previous_pair(store, materials):
    _intake_full(store, "v1", materials["v1"], "1.0.0")
    _approve(store, "v1")
    store.promote("v1")
    v1_id = store.status()["current_pair_id"]

    _intake_full(store, "v2", materials["v2"], "2.0.0")
    _approve(store, "v2")
    store.promote("v2")
    assert store.status()["current_pair_id"] != v1_id

    restored = store.rollback()
    assert restored == v1_id
    assert store.status()["current_pair_id"] == v1_id
    assert store.provenance()["source"] == "candidate/v1"


def test_rollback_without_previous_raises(store, materials):
    _intake_full(store, "v1", materials["v1"], "1.0.0")
    _approve(store, "v1")
    store.promote("v1")
    # No previous link exists for the first promotion.
    assert not store.previous_link.exists()
    with pytest.raises(StateError):
        store.rollback()


def test_pair_id_stable_but_distinct(store, materials):
    _intake_full(store, "v1", materials["v1"], "1.0.0")
    _intake_full(store, "v2", materials["v2"], "2.0.0")
    first = store.pair_id("v1")
    assert store.pair_id("v1") == first
    assert store.pair_id("v2") != first


def test_audit_tampering_detected(store, materials):
    _intake_full(store, "v1", materials["v1"], "1.0.0")
    _approve(store, "v1")
    store.promote("v1")
    assert store.verify_audit_chain() is True

    log = store.audit_log.read_text()
    tampered = log.replace("promote", "tampered-event", 1)
    store.audit_log.write_text(tampered)
    assert store.verify_audit_chain() is False


def test_unknown_label_raises(store):
    with pytest.raises(StateError):
        store.preflight("ghost")


def test_cli_exit_codes_and_status(store, materials, capsys):
    root = str(store.root)
    store.intake("v2", "signer_config", materials["v2"]["signer_config"], "2.0.0")

    assert main(["--root", root, "preflight", "--label", "v2"]) == EXIT_MISSING
    assert main(["--root", root, "status", "--json"]) == 0
    payload = capsys.readouterr().out
    assert "candidate" in payload

    for kind in ("issuer_cert", "issuer_key", "root_cert"):
        store.intake("v2", kind, materials["v2"][kind], "2.0.0")
    assert main(["--root", root, "preflight", "--label", "v2"]) == EXIT_COMPAT
