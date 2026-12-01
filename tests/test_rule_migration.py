# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from pathlib import Path

import pytest

from packageurl_migration.cli import main as cli_main
from packageurl_migration.engine import compare_outcomes, validate_purl
from packageurl_migration.migration import (
    build_receipt,
    confirm_items,
    effective_review_state,
    load_receipt,
    next_receipt_id,
    rollback_verify,
    write_receipt,
)
from packageurl_migration.models import (
    REVIEW_CONFIRMED,
    REVIEW_PENDING,
    RuleSet,
    load_ledger,
    sha256_of,
)

EXAMPLES = Path(__file__).parent.parent / "tools" / "rule_migration" / "examples"
V1 = EXAMPLES / "rules" / "v1"
V2 = EXAMPLES / "rules" / "v2"
LEDGER = EXAMPLES / "ledger.json"
FIXED_NOW = "2026-11-16T00:00:00Z"


@pytest.fixture
def rulesets():
    return RuleSet.load(V1), RuleSet.load(V2)


@pytest.fixture
def ledger():
    return load_ledger(LEDGER)


@pytest.fixture
def work_dir(tmp_path):
    target = tmp_path / "migration-work"
    target.mkdir()
    return target


@pytest.fixture
def receipt(rulesets, ledger, work_dir):
    old, new = rulesets
    built = build_receipt(
        ledger=ledger,
        old_ruleset=old,
        new_ruleset=new,
        receipt_id="RCP-0001",
        created_at=FIXED_NOW,
        strict=True,
    )
    write_receipt(built, work_dir)
    return built


def test_snapshot_fingerprint_is_stable_and_per_rule(rulesets):
    old, new = rulesets
    assert old.fingerprint() == old.fingerprint()
    assert old.fingerprint() != new.fingerprint()
    assert set(old.rules) == {"maven", "npm", "pypi"}
    assert set(new.rules) == {"maven", "npm", "pypi", "swid"}
    assert old.rules["pypi"].fingerprint() != new.rules["pypi"].fingerprint()
    assert old.rules["npm"].fingerprint() != new.rules["npm"].fingerprint()
    assert old.rules["maven"].fingerprint() != new.rules["maven"].fingerprint()


def test_all_five_change_statuses_are_classified(rulesets, ledger):
    old, new = rulesets
    observed = {}
    for coordinate in ledger:
        old_outcome = validate_purl(coordinate.purl, old.rules, strict=True)
        new_outcome = validate_purl(coordinate.purl, new.rules, strict=True)
        status, reason = compare_outcomes(old_outcome, new_outcome)
        observed.setdefault(status, []).append(coordinate.item_id)

    assert observed["regressed"] == ["COORD-0001", "COORD-0002", "COORD-0006"]
    assert observed["improved"] == ["COORD-0003"]
    assert observed["changed"] == ["COORD-0004"]
    assert observed["incomparable"] == ["COORD-0005"]
    assert observed["unchanged"] == ["COORD-0007"]

    swid = next(item for item in ledger if item.item_id == "COORD-0005")
    old_outcome = validate_purl(swid.purl, old.rules, strict=True)
    new_outcome = validate_purl(swid.purl, new.rules, strict=True)
    status, reason = compare_outcomes(old_outcome, new_outcome)
    assert status == "incomparable"
    assert reason == "unknown-type"


def test_only_changed_coordinates_need_review(receipt):
    by_id = {item.item_id: item for item in receipt.items}
    assert by_id["COORD-0001"].review_state == REVIEW_PENDING
    assert by_id["COORD-0004"].review_state == REVIEW_PENDING
    assert by_id["COORD-0005"].review_state == REVIEW_PENDING
    assert by_id["COORD-0003"].review_state == REVIEW_CONFIRMED
    assert by_id["COORD-0007"].review_state == REVIEW_CONFIRMED
    assert receipt.summary["review_pending"] == 5
    assert receipt.summary["review_confirmed"] == 2
    assert receipt.summary["total"] == 7


def test_original_approval_basis_is_never_overwritten(rulesets, ledger, receipt):
    by_id = {item.item_id: item for item in receipt.items}
    ledger_by_id = {item.item_id: item for item in ledger}

    swid_item = by_id["COORD-0005"]
    assert swid_item.old_outcome["status"] == "unknown-type"
    assert swid_item.new_outcome["status"] == "valid"
    assert swid_item.incomparable_reason == "unknown-type"
    assert ledger_by_id["COORD-0005"].approved_finding["status"] == "unknown-type"

    regressed = by_id["COORD-0001"]
    assert regressed.old_outcome["findings"] == []
    assert regressed.new_outcome["findings"][0]["code"] == "name-pattern"

    reloaded = json.loads(LEDGER.read_text(encoding="utf-8"))
    assert reloaded["coordinates"][0]["approved_finding"]["findings"] == []


def test_receipt_digest_covers_full_content(receipt, work_dir):
    on_disk = load_receipt(work_dir / "receipts" / "RCP-0001.json")
    assert on_disk.verify_digest()
    tampered = on_disk.to_dict()
    tampered["items"][0]["detail"] = "tampered"
    tampered_path = work_dir / "receipts" / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    assert not load_receipt(tampered_path).verify_digest()


def test_receipt_ids_are_sequential(work_dir, rulesets, ledger):
    old, new = rulesets
    assert next_receipt_id(work_dir) == "RCP-0001"
    first = build_receipt(ledger, old, new, next_receipt_id(work_dir), FIXED_NOW, strict=True)
    write_receipt(first, work_dir)
    assert next_receipt_id(work_dir) == "RCP-0002"
    second = build_receipt(ledger, old, new, next_receipt_id(work_dir), FIXED_NOW, strict=True)
    write_receipt(second, work_dir)
    assert next_receipt_id(work_dir) == "RCP-0003"
    with pytest.raises(FileExistsError):
        write_receipt(first, work_dir)


def test_confirm_flow_keeps_receipt_immutable(receipt, work_dir):
    original_bytes = (work_dir / "receipts" / "RCP-0001.json").read_bytes()
    result = confirm_items(
        work_dir=work_dir,
        receipt_id="RCP-0001",
        item_ids={"COORD-0001", "COORD-0005"},
        confirmed_by="reviewer-a",
        confirmed_at=FIXED_NOW,
        note="Accepted after manual migration review.",
    )
    assert result["confirmed"] == ["COORD-0001", "COORD-0005"]
    assert (work_dir / "receipts" / "RCP-0001.json").read_bytes() == original_bytes

    states = effective_review_state(receipt, work_dir)
    assert states["COORD-0001"] == REVIEW_CONFIRMED
    assert states["COORD-0005"] == REVIEW_CONFIRMED
    assert states["COORD-0002"] == REVIEW_PENDING

    log = json.loads((work_dir / "review-log.json").read_text(encoding="utf-8"))
    entries = log["entries"]
    assert len(entries) == 2
    for entry in entries:
        unsigned = {k: v for k, v in entry.items() if k != "digest"}
        assert entry["digest"] == sha256_of(unsigned)
        assert entry["receipt_digest"] == receipt.digest

    again = confirm_items(
        work_dir=work_dir,
        receipt_id="RCP-0001",
        item_ids={"COORD-0001", "COORD-0002"},
        confirmed_by="reviewer-a",
        confirmed_at=FIXED_NOW,
    )
    assert set(again["confirmed"]) == {"COORD-0002"}
    assert set(again["already_confirmed"]) == {"COORD-0001"}
    assert len(json.loads((work_dir / "review-log.json").read_text())["entries"]) == 3


def test_confirm_unknown_item_is_rejected(receipt, work_dir):
    with pytest.raises(KeyError):
        confirm_items(
            work_dir=work_dir,
            receipt_id="RCP-0001",
            item_ids={"COORD-9999"},
            confirmed_by="reviewer-a",
            confirmed_at=FIXED_NOW,
        )


def test_rollback_reconciles_every_item_for_both_generations(receipt, rulesets, work_dir):
    old, new = rulesets
    old_report = rollback_verify(receipt=receipt, ruleset=old, work_dir=work_dir)
    new_report = rollback_verify(receipt=receipt, ruleset=new, work_dir=work_dir)

    for report in (old_report, new_report):
        assert report["receipt_digest_ok"]
        assert report["all_items_match"]
        assert len(report["items"]) == 7
        assert all(line["matches"] for line in report["items"])

    assert old_report["replayed_generation"] == "2026.10"
    assert new_report["replayed_generation"] == "2026.11"
    signatures = {line["item_id"]: line for line in old_report["items"]}
    new_signatures = {line["item_id"]: line for line in new_report["items"]}
    assert (
        signatures["COORD-0001"]["replayed_outcome_signature"]
        != new_signatures["COORD-0001"]["replayed_outcome_signature"]
    )
    assert (
        signatures["COORD-0007"]["replayed_outcome_signature"]
        == new_signatures["COORD-0007"]["replayed_outcome_signature"]
    )


def test_rollback_detects_tampered_receipt(receipt, rulesets, work_dir):
    old, _ = rulesets
    path = work_dir / "receipts" / "RCP-0001.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["items"][0]["new_outcome"]["findings"] = []
    path.write_text(json.dumps(data), encoding="utf-8")
    tampered = load_receipt(path)
    report = rollback_verify(receipt=tampered, ruleset=old, work_dir=work_dir)
    assert report["receipt_digest_ok"] is False


def test_rollback_rejects_unrelated_ruleset(receipt, rulesets, work_dir):
    _, new = rulesets
    unrelated = RuleSet(
        generation="2099.01",
        created_at=FIXED_NOW,
        rules={},
    )
    with pytest.raises(ValueError):
        rollback_verify(receipt=receipt, ruleset=unrelated, work_dir=work_dir)


def test_unparseable_purl_is_comparable_when_stable(rulesets):
    old, new = rulesets
    bad = "not-a-purl"
    old_outcome = validate_purl(bad, old.rules)
    new_outcome = validate_purl(bad, new.rules)
    assert old_outcome.status == "unparseable"
    status, reason = compare_outcomes(old_outcome, new_outcome)
    assert status == "unchanged"
    assert reason is None


def test_cli_end_to_end(rulesets, ledger, work_dir, tmp_path, monkeypatch, capsys):
    exit_code = cli_main(
        [
            "migrate",
            "--old-ruleset", str(V1),
            "--new-ruleset", str(V2),
            "--ledger", str(LEDGER),
            "--work-dir", str(work_dir),
            "--strict",
            "--created-at", FIXED_NOW,
        ]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["receipt_id"] == "RCP-0001"
    assert payload["summary"]["total"] == 7

    exit_code = cli_main(
        [
            "confirm",
            "--receipt", "RCP-0001",
            "--work-dir", str(work_dir),
            "--all-pending",
            "--by", "reviewer-a",
            "--at", FIXED_NOW,
        ]
    )
    assert exit_code == 0
    confirmed = json.loads(capsys.readouterr().out)["confirmed"]
    assert len(confirmed) == 5

    exit_code = cli_main(
        [
            "rollback",
            "--receipt", "RCP-0001",
            "--ruleset", str(V2),
            "--work-dir", str(work_dir),
        ]
    )
    assert exit_code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["all_items_match"]

    exit_code = cli_main(["snapshot", str(V2)])
    snapshot = json.loads(capsys.readouterr().out)
    assert snapshot["generation"] == "2026.11"
    assert "swid" in snapshot["rule_fingerprints"]
