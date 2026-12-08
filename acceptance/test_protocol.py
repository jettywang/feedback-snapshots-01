"""Pure-logic tests for batch identity and deterministic recovery decision."""

import sys
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[1]
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from ledger.identity import (  # noqa: E402
    RunIdentity,
    Side,
    new_batch_id,
    parse_qualified_gid,
    qualified_gid,
)
from ledger.models import Flow, canonical_payload, payload_digest  # noqa: E402
from ledger.recovery import decide_outcome  # noqa: E402


def test_gids_are_side_qualified_and_globally_unique():
    run = RunIdentity(experiment="fs0123456789abcdef", peer=1, instance="inst", pid=42)
    batch_a = new_batch_id(run, 1)
    batch_b = new_batch_id(run, 1)
    assert batch_a != batch_b  # random suffix disambiguates same peer/seq
    gid_old_a = qualified_gid(Side.OLD, batch_a)
    gid_new_a = qualified_gid(Side.NEW, batch_a)
    assert gid_old_a != gid_new_a
    assert parse_qualified_gid(gid_old_a) == (Side.OLD, batch_a)
    assert parse_qualified_gid(gid_new_a) == (Side.NEW, batch_a)
    # A raw local number shared by both sides is outside the namespace and is
    # attributed through the journal instead.
    assert parse_qualified_gid("txn-777") is None
    assert len(gid_old_a) < 128


def test_same_local_number_on_two_sides_does_not_collide_in_journal_keys():
    # Two different global batches deliberately reuse local number 777.
    x = "Bexp-p1-s9101-aaaaaaaaaa"
    y = "Bexp-p2-s9102-bbbbbbbbbb"
    journal_old_x = {"batch_id": x, "side": "old", "gid": "txn-777",
                     "decision": None, "phase": "PREPARED"}
    journal_new_y = {"batch_id": y, "side": "new", "gid": "txn-777",
                     "decision": "COMMIT", "phase": "DECIDED"}
    # Per-side gid indexes are independent dicts; the merged decision is by
    # global batch id and each side resolves only its own exact GID.
    old_gid_map = {journal_old_x["gid"]: journal_old_x}
    new_gid_map = {journal_new_y["gid"]: journal_new_y}
    assert old_gid_map["txn-777"]["batch_id"] == x
    assert new_gid_map["txn-777"]["batch_id"] == y
    assert decide_outcome({"old": journal_old_x})[0] == "ABORT"
    assert decide_outcome({"new": journal_new_y})[0] == "COMMIT"


def test_decision_rule_distinguishes_prepare_loss_from_commit_loss():
    # Prepared-then-disconnected: no durable commit decision -> abort.
    assert decide_outcome({"old": {"decision": None}, "new": {"decision": None}})[0] == "ABORT"
    # Last confirmation lost after the coordinator commit record -> commit.
    assert decide_outcome({
        "old": {"decision": "COMMIT"},
        "new": {"decision": None},
    })[0] == "COMMIT"
    assert decide_outcome({
        "old": {"decision": "COMMIT"},
        "new": {"decision": "COMMIT"},
    })[0] == "COMMIT"


def test_payload_digest_is_order_independent_and_stable():
    flows1 = [Flow("a-0", "acct", 100, 0), Flow("a-1", "acct", -25, 1)]
    flows2 = [Flow("a-1", "acct", -25, 1), Flow("a-0", "acct", 100, 0)]
    p1, p2 = canonical_payload(flows1), canonical_payload(flows2)
    assert p1 == p2
    assert payload_digest(p1) == payload_digest(p2)
    assert len(payload_digest(p1)) == 64
