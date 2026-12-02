"""Tests for the in-memory hardware identity-recheck example.

These tests drive the three fake hardware state records through the same
unmodified ``securesystemslib`` HSMSigner flow as
``examples/hardware_identity_recheck/run_example.py`` and assert the three
required conclusions: recovered original key, explicit rotation and
unconfirmable current identity (pending verification).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_DIR = REPO_ROOT / "examples" / "hardware_identity_recheck"
sys.path.insert(0, str(EXAMPLE_DIR))

# Install the in-memory pkcs11 shim before importing the signer package so
# the real HSMSigner binds to the model instead of missing python-pkcs11.
from hw_recheck.memory_pkcs11 import (  # noqa: E402
    HardwareUnavailable,
    install_pkcs11_shim,
)

install_pkcs11_shim()

from hw_recheck import records as R  # noqa: E402
from hw_recheck.auditor import classify_exception  # noqa: E402
from hw_recheck.scenarios import (  # noqa: E402
    load_all_states,
    run_flaky_retry,
    run_original,
    run_rotation,
    run_unconfirmed,
    write_evidence,
)


@pytest.fixture(scope="module")
def states_by_id() -> dict[str, dict]:
    return {state["state_id"]: state for state in load_all_states()}


def _stage_records(result) -> dict[str, R.KeyCheckRecord]:
    return {record.stage: record for record in result.records}


def test_three_fake_state_records_are_delivered(states_by_id):
    assert set(states_by_id) == {
        "state-01-original-recovered",
        "state-02-explicit-rotation",
        "state-03-identity-unconfirmed",
    }
    states_dir = EXAMPLE_DIR / "states"
    for filename in (
        "state_01_original_recovered.json",
        "state_02_explicit_rotation.json",
        "state_03_identity_unconfirmed.json",
    ):
        path = states_dir / filename
        assert path.is_file()
        record = json.loads(path.read_text(encoding="utf-8"))
        assert record["record_kind"] == "fake_hardware_state"
        assert record["token"]["label"] == "Publisher HSM #15835999"
        assert record["keys"][0]["public_key_pem"].startswith(
            "-----BEGIN PUBLIC KEY-----"
        )
        assert len(record["keys"][0]["spki_sha256"]) == 64

    rotation = states_by_id["state-02-explicit-rotation"]["rotation"]
    assert rotation["authorization_signature_der_hex"]
    assert rotation["signer_keyid"] == (
        states_by_id["state-02-explicit-rotation"][
            "previous_approved_identity"
        ]["keyid_default"]
    )


def test_scenario_one_recovers_original_approved_key(states_by_id):
    result = run_original(states_by_id["state-01-original-recovered"])

    assert result.as_expected
    assert result.conclusion_code == R.CONCLUSION_ORIGINAL
    stages = _stage_records(result)
    assert stages[R.STAGE_CONSTRUCTION].status == R.STATUS_MATCH
    assert stages[R.STAGE_IMPORT].status == R.STATUS_MATCH
    first_signing = stages[R.STAGE_FIRST_SIGNING]
    assert first_signing.status == R.STATUS_MATCH
    assert first_signing.signature_check["approved_verified"] is True
    assert first_signing.signature_check["device_current_verified"] is True
    assert first_signing.provenance["sign_interface"].endswith("Signer.sign")

    # The ordinary signing call really executed the original HSMSigner path
    # against the in-memory model (private key lookup + ECDSA sign events).
    operations = [event["operation"] for event in result.device_audit]
    assert "pkcs11.get_key" in operations
    assert "pkcs11.sign" in operations

    report = result.report
    assert report["approved_identity"]["keyid"] == (
        stages[R.STAGE_FIRST_SIGNING].approved["keyid"]
    )


def test_scenario_two_detects_and_confirms_explicit_rotation(states_by_id):
    result = run_rotation(states_by_id["state-02-explicit-rotation"])

    assert result.as_expected
    assert result.conclusion_code == R.CONCLUSION_ROTATION
    stages = _stage_records(result)

    auth = stages[R.STAGE_ROTATION_AUTHORIZATION]
    assert auth.status == R.STATUS_MATCH
    assert auth.signature_check[
        "rotation_statement_verified_by_previous_approved_key"
    ] is True

    construction = stages[R.STAGE_CONSTRUCTION]
    assert construction.status == R.STATUS_MISMATCH
    assert construction.approved["keyid"] != construction.observed["keyid"]

    import_record = stages[R.STAGE_IMPORT]
    assert import_record.status == R.STATUS_MISMATCH

    reapproval = stages[R.STAGE_REAPPROVAL]
    assert reapproval.status == R.STATUS_MATCH

    first_signing = stages[R.STAGE_FIRST_SIGNING]
    assert first_signing.status == R.STATUS_MISMATCH
    # The signature is labelled with the OLD approved keyid but the old
    # approved key cannot verify it; the device's current rotated key does.
    assert first_signing.signature_check["approved_verified"] is False
    assert first_signing.signature_check["device_current_verified"] is True
    assert (
        first_signing.comparison["signature_keyid_label"]
        == result.report["previous_approval"]["keyid"]
    )

    post_rotation = stages[R.STAGE_POST_ROTATION_SIGNING]
    assert post_rotation.status == R.STATUS_MATCH
    assert post_rotation.signature_check["approved_verified"] is True
    assert (
        post_rotation.signature_check["approved_verified"]
        and result.report["rotated_approval"]["keyid"]
        != result.report["previous_approval"]["keyid"]
    )

    operations = [event["operation"] for event in result.device_audit]
    assert operations.count("pkcs11.sign") == 2


def test_scenario_three_marks_identity_unconfirmed_pending(states_by_id):
    result = run_unconfirmed(states_by_id["state-03-identity-unconfirmed"])

    assert result.as_expected
    assert result.conclusion_code == R.CONCLUSION_UNCONFIRMED
    stages = _stage_records(result)
    for stage in (
        R.STAGE_CONSTRUCTION,
        R.STAGE_IMPORT,
        R.STAGE_FIRST_SIGNING,
    ):
        record = stages[stage]
        assert record.status == R.STATUS_PENDING
        assert record.error is not None
        assert record.error["error_type"] == "HardwareUnavailable"

    first_signing = stages[R.STAGE_FIRST_SIGNING]
    assert first_signing.comparison["sign_invoked"] is True
    assert first_signing.signature_check is None
    assert first_signing.provenance["sign_interface"].endswith("Signer.sign")

    # The original sign() interface was still invoked and failed on the
    # modelled backend outage (private key object lookup attempted).
    operations = [event["operation"] for event in result.device_audit]
    assert "pkcs11.open" in operations
    assert any(
        event["operation"] == "pkcs11.get_key"
        and event["object_class"] == "PRIVATE_KEY"
        for event in result.device_audit
    )
    assert "pkcs11.sign" not in operations


def test_flaky_outage_records_pending_then_recovers(states_by_id):
    result = run_flaky_retry(states_by_id["state-03-identity-unconfirmed"])

    assert result.conclusion_code == R.CONCLUSION_TRANSIENT_RECOVERED
    attempts = [
        record
        for record in result.records
        if record.stage == R.STAGE_TRANSIENT_ATTEMPT
    ]
    assert len(attempts) == 2
    assert all(record.status == R.STATUS_PENDING for record in attempts)

    final_retry = next(
        record
        for record in result.records
        if record.stage == R.STAGE_TRANSIENT_RETRY
    )
    assert final_retry.status == R.STATUS_MATCH
    assert final_retry.approved is not None
    assert final_retry.approved["keyid"] == final_retry.observed["keyid"]

    signing = next(
        record
        for record in result.records
        if record.stage == R.STAGE_FIRST_SIGNING
    )
    assert signing.signature_check["approved_verified"] is True


def test_classify_unavailable_as_pending():
    status, error_type, _message = classify_exception(
        HardwareUnavailable("boom")
    )
    assert status == R.STATUS_PENDING
    assert error_type == "HardwareUnavailable"


def test_write_evidence_persists_all_records(tmp_path: Path):
    summary = write_evidence(tmp_path)

    assert summary["all_expected_conclusions"] is True
    assert (tmp_path / "run_summary.json").is_file()
    assert (tmp_path / "check_records.jsonl").is_file()
    for filename in (
        "scenario_01_original_recovered.json",
        "scenario_02_explicit_rotation.json",
        "scenario_03_identity_unconfirmed.json",
        "scenario_04_flaky_transient_retry.json",
    ):
        assert (tmp_path / filename).is_file()

    records = [
        json.loads(line)
        for line in (tmp_path / "check_records.jsonl").read_text(
            encoding="utf-8"
        ).splitlines()
    ]
    statuses = {(record["stage"], record["status"]) for record in records}
    assert ("construction", "MATCH") in statuses
    assert ("construction", "MISMATCH") in statuses
    assert ("construction", "PENDING_VERIFICATION") in statuses
    assert any(
        record["status"] == "PENDING_VERIFICATION"
        and record["stage"] == "transient_retry_attempt"
        for record in records
    )

    written_summary = json.loads(
        (tmp_path / "run_summary.json").read_text(encoding="utf-8")
    )
    assert [
        item["conclusion_code"] for item in written_summary["scenarios"][:3]
    ] == [
        R.CONCLUSION_ORIGINAL,
        R.CONCLUSION_ROTATION,
        R.CONCLUSION_UNCONFIRMED,
    ]


def test_run_example_cli_end_to_end(tmp_path: Path):
    outdir = tmp_path / "records"
    completed = subprocess.run(
        [
            sys.executable,
            str(EXAMPLE_DIR / "run_example.py"),
            "--outdir",
            str(outdir),
            "--quiet",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    summary = json.loads(
        (outdir / "run_summary.json").read_text(encoding="utf-8")
    )
    assert summary["all_expected_conclusions"] is True
    assert (outdir / "check_records.jsonl").is_file()
