"""Tests for the approval delivery migration example."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from josepy import jwa, jws

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "approval_delivery.py"


def _load_example():
    spec = importlib.util.spec_from_file_location("approval_delivery", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


approval_delivery = _load_example()


@pytest.fixture(scope="module")
def keyring():
    return {
        "approver-a": approval_delivery.load_test_key("rsa1024_key.pem"),
        "approver-b": approval_delivery.load_test_key("rsa2048_key.pem"),
    }


@pytest.fixture(scope="module")
def payload():
    return approval_delivery.canonical_json({"release": "rel-2026-11", "artifact": "sha256:abc"})


def _one_approval(payload, keyring, version="v1"):
    return approval_delivery.build_bundle(
        payload,
        keyring,
        archive_id="archive-rel-2026-11",
        approval_version=version,
        required_approvals=1,
        requests=(approval_delivery.ApprovalRequest("approval-one-" + version, "approver-a"),),
    )


def _two_approvals(payload, keyring, version="v2"):
    return approval_delivery.build_bundle(
        payload,
        keyring,
        archive_id="archive-rel-2026-11",
        approval_version=version,
        required_approvals=2,
        requests=(
            approval_delivery.ApprovalRequest("approval-two-a-" + version, "approver-a"),
            approval_delivery.ApprovalRequest("approval-two-b-" + version, "approver-b"),
        ),
    )


def test_single_approval_uses_legacy_compact(payload, keyring):
    bundle = _one_approval(payload, keyring)
    plan = approval_delivery.plan_delivery(bundle, archive_stored=True)

    assert plan.mode == approval_delivery.LEGACY_FULL
    assert plan.complete_conditions_channel == "legacy-compact-and-archive-json"
    assert len(plan.receipts) == 1
    receipt = plan.receipts[0]
    assert receipt.complete is True
    assert receipt.approval_id == "approval-one-v1"
    assert receipt.compact.count(b".") == 2

    parsed = approval_delivery.ApprovalJWS.from_compact(receipt.compact)
    assert parsed.payload == payload
    assert parsed.verify(keyring["approver-a"].public_key()) is True
    assert parsed.signature.combined.release_sha256 == approval_delivery.payload_sha256(payload)


def test_single_approval_archive_json_remains_complete(payload, keyring):
    bundle = _one_approval(payload, keyring)
    plan = approval_delivery.plan_delivery(bundle, archive_stored=True)
    jobj = json.loads(plan.archive_json)

    assert set(jobj) == {"payload", "signatures"}
    assert len(jobj["signatures"]) == 1
    assert "protected" in jobj["signatures"][0]
    assert bundle.review(keyring).complete is True


def test_two_approvals_are_both_preserved_in_json(payload, keyring):
    bundle = _two_approvals(payload, keyring)
    plan = approval_delivery.plan_delivery(bundle, archive_stored=True)
    jobj = json.loads(plan.archive_json)

    assert plan.mode == approval_delivery.LEGACY_PROJECTION
    assert plan.complete_conditions_channel == "archive-json"
    assert set(jobj) == {"payload", "signatures"}
    assert len(jobj["signatures"]) == 2

    approval_ids = set()
    for signature in jobj["signatures"]:
        header = approval_delivery.ApprovalHeader.from_json(
            json.loads(approval_delivery.json_util.decode_b64jose(signature["protected"]).decode())
        )
        approval_ids.add(header.approval_id)
        assert header.required_approvals == 2
    assert approval_ids == {"approval-two-a-v2", "approval-two-b-v2"}

    review = bundle.review(keyring)
    assert review.complete is True
    assert [record.signature_valid for record in review.records] == [True, True]
    assert [record.claims_valid for record in review.records] == [True, True]


def test_two_approvals_cannot_be_compacted_as_a_complete_receipt(payload, keyring):
    bundle = _two_approvals(payload, keyring)
    plan = approval_delivery.plan_delivery(bundle, archive_stored=True)

    assert len(plan.receipts) == 2
    assert all(receipt.complete is False for receipt in plan.receipts)
    assert len({receipt.compact for receipt in plan.receipts}) == 2

    for approval in bundle.approvals:
        with pytest.raises(approval_delivery.LegacyChannelBlocked):
            bundle.legacy_receipt(approval)
        projection = bundle.legacy_receipt(approval, allow_projection=True)
        assert projection.complete is False

    with pytest.raises(AssertionError):
        bundle.jws().to_compact()


def test_compact_requires_protected_alg_and_single_signature(payload, keyring):
    protected_alg = jws.JWS.sign(
        payload=payload, key=keyring["approver-a"], alg=jwa.RS256, protect=frozenset(["alg"])
    )
    assert protected_alg.to_compact().count(b".") == 2

    unprotected_alg = jws.JWS.sign(payload=payload, key=keyring["approver-a"], alg=jwa.RS256)
    with pytest.raises(AssertionError):
        unprotected_alg.to_compact()


def test_compact_drops_unprotected_header(payload, keyring):
    receipt = approval_delivery.ApprovalSignature.sign(
        payload=payload,
        key=keyring["approver-a"],
        alg=jwa.RS256,
        include_jwk=False,
        protect=frozenset(["alg", "approval_id"]),
        approval_id="approval-v1",
        kid="must-not-be-relied-on",
    )
    assert receipt.header.kid == "must-not-be-relied-on"

    compact = approval_delivery.ApprovalJWS(payload=payload, signatures=(receipt,)).to_compact()
    parsed = approval_delivery.ApprovalJWS.from_compact(compact)
    assert parsed.signature.header.kid is None
    assert parsed.signature.combined.kid is None


def test_receipt_refuses_unprotected_claims(payload, keyring):
    bundle = _one_approval(payload, keyring)
    approval = bundle.approvals[0]
    signature = approval_delivery.ApprovalSignature.sign(
        payload=payload,
        key=keyring["approver-a"],
        alg=jwa.RS256,
        include_jwk=False,
        protect=approval_delivery.REQUIRED_PROTECTED - {"signer"},
        archive_id=bundle.archive_id,
        approval_id="approval-one-v1",
        approval_version=bundle.approval_version,
        required_approvals=1,
        release_sha256=approval_delivery.payload_sha256(payload),
        approval_set_sha256=bundle.approval_set_sha256,
        signer="approver-a",
    )
    unsafe = approval_delivery.Approval(request=approval.request, signature=signature)
    tampered = approval_delivery.ApprovalBundle(
        archive_id=bundle.archive_id,
        approval_version=bundle.approval_version,
        required_approvals=1,
        payload=payload,
        approvals=(unsafe,),
    )
    with pytest.raises(approval_delivery.LegacyChannelBlocked):
        tampered.legacy_receipt(tampered.approvals[0])


def test_two_approvals_need_distinct_signers(payload, keyring):
    with pytest.raises(approval_delivery.DeliveryError, match="distinct signers"):
        approval_delivery.build_bundle(
            payload,
            keyring,
            archive_id="archive-rel-2026-11",
            approval_version="v9",
            required_approvals=2,
            requests=(
                approval_delivery.ApprovalRequest("approval-a", "approver-a"),
                approval_delivery.ApprovalRequest("approval-b", "approver-a"),
            ),
        )


def test_consumer_requiring_complete_conditions_waits(payload, keyring):
    bundle = _two_approvals(payload, keyring)

    wait_plan = approval_delivery.plan_delivery(
        bundle, archive_stored=True, consumer_requires_complete=True
    )
    assert wait_plan.mode == approval_delivery.WAIT
    assert wait_plan.complete_conditions_channel == "approved-new-channel"
    assert wait_plan.receipts == ()

    new_plan = approval_delivery.plan_delivery(
        bundle,
        archive_stored=True,
        consumer_requires_complete=True,
        new_channel_available=True,
    )
    assert new_plan.mode == approval_delivery.NEW_CHANNEL
    assert new_plan.archive_json is not None


def test_no_archive_means_wait(payload, keyring):
    bundle = _one_approval(payload, keyring)
    plan = approval_delivery.plan_delivery(bundle, archive_stored=False)
    assert plan.mode == approval_delivery.WAIT
    assert plan.archive_json is None


def test_same_payload_updated_approval_keeps_versions(payload, keyring):
    store = approval_delivery.ArchiveStore()
    first = _one_approval(payload, keyring, version="v1")
    second = _two_approvals(payload, keyring, version="v2")
    updated = _one_approval(payload, keyring, version="v3")

    for bundle in (first, second, updated):
        store.put(bundle)

    reviews = store.review(keyring)
    assert [review.approval_version for review in reviews] == ["v1", "v2", "v3"]
    assert [review.archive_id for review in reviews] == [
        "archive-rel-2026-11",
        "archive-rel-2026-11",
        "archive-rel-2026-11",
    ]
    assert all(review.complete for review in reviews)
    assert len({review.records[0].approval_id for review in reviews}) == 3
    assert len({bundle.payload for bundle in store.bundles()}) == 1

    # Re-review the serialized v2 record independently: both signatures survive
    # the round trip, and the version attribution is unchanged.
    v2 = store.bundles()[1]
    reparsed = approval_delivery.ApprovalJWS.json_loads(v2.archive_json())
    assert repr(reparsed) == repr(v2.jws())
    reparsed_review = approval_delivery.ApprovalBundle(
        archive_id=v2.archive_id,
        approval_version=v2.approval_version,
        required_approvals=v2.required_approvals,
        payload=reparsed.payload,
        approvals=tuple(
            approval_delivery.Approval(request=approval.request, signature=signature)
            for approval, signature in zip(v2.approvals, reparsed.signatures)
        ),
    ).review(keyring)
    assert reparsed_review.complete is True
    assert reparsed_review.approval_version == "v2"
    assert {record.approval_id for record in reparsed_review.records} == {
        "approval-two-a-v2",
        "approval-two-b-v2",
    }


def test_review_detects_tampered_payload(payload, keyring):
    bundle = _two_approvals(payload, keyring)
    tampered = approval_delivery.ApprovalBundle(
        archive_id=bundle.archive_id,
        approval_version=bundle.approval_version,
        required_approvals=2,
        payload=payload + b" ",
        approvals=bundle.approvals,
    )
    review = tampered.review(keyring)
    assert review.complete is False
    assert all(not record.claims_valid for record in review.records)
    assert all(record.signature_valid is False for record in review.records)


def test_demo_runs(payload):
    output = approval_delivery.demo()
    assert "one-approval: 1 receipts" in output
    assert "two-approval: archive signatures=2" in output
    assert "wait-for-new-channel" in output
    assert "same-payload versions: v1, v2, v3" in output
