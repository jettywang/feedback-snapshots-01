"""Deterministic fault injection for the cutover recovery acceptance window.

Each driver builds a real in-doubt state against the live PostgreSQL pair and
then terminates the process with ``os._exit`` while its prepared-side client
connections are still open -- matching an application crash / link drop after
``PREPARE TRANSACTION``.  The prepared transactions survive server-side.

Scenarios
---------
fault-a         : exact prompt story -- old side prepared (qualified GID),
                  the new backend connection is terminated mid-transaction.
                  No COMMIT decision exists -> recovery must abort old.
fault-a2        : both sides prepared, coordinator dies before the decision
                  record -> recovery must abort both.
fault-b         : both sides prepared, durable COMMIT decision written and
                  both COMMIT PREPARED acknowledged; the process dies before
                  completion/acknowledgement -> recovery verifies commit.
collision       : two different batches use the same raw local GID ``txn-777``
                  on opposite sides with opposite outcomes (X abort on old,
                  Y commit on new) -> recovery must attribute each GID to the
                  correct batch/action without cross-talk.
"""

from __future__ import annotations

import os
import sys
import time
from typing import Any

from ledger.coordinator import BatchSpec, DualBackendCoordinator
from ledger.identity import RunIdentity, Side, new_batch_id
from acceptance.harness import ensure_dirs, make_flows, write_json


def _peer() -> int:
    return int(os.environ.get("LAB_PEER", "0") or "0")


def _coordinator(peer: int | None = None) -> DualBackendCoordinator:
    run = RunIdentity.from_env(peer=_peer() if peer is None else peer)
    old = __import__("ledger.backend", fromlist=["LedgerBackend"]).LedgerBackend.from_env(Side.OLD)
    new = __import__("ledger.backend", fromlist=["LedgerBackend"]).LedgerBackend.from_env(Side.NEW)
    old.ensure_schema()
    new.ensure_schema()
    return DualBackendCoordinator(old, new, run=run)


def _plant(name: str, manifest: dict[str, Any]) -> None:
    ensure_dirs()
    manifest["planted_at"] = time.time()
    path = write_json(f"faults/{name}.json", manifest)
    print(f"[fault:{name}] manifest written -> {path}", flush=True)
    sys.stdout.flush()
    # Abrupt death: no connection close / transaction cleanup.  Prepared xacts
    # remain durable on the PostgreSQL servers.
    os._exit(0)


def fault_a() -> None:
    coord = _coordinator()
    run = coord.run
    bid = new_batch_id(run, 9001)
    flows = make_flows(bid, seed=101, account_prefix="fault-a")
    spec = BatchSpec.build(run, flows, batch_id=bid, seq=9001)
    coord.plan_batch(spec)

    old_op = coord.prepare_side(spec, Side.OLD)
    print(f"[fault-a] OLD prepared gid={old_op.gid} pid={old_op.backend_pid}", flush=True)

    new_op = coord.open_side(spec, Side.NEW)
    print(f"[fault-a] NEW open tx pid={new_op.backend_pid}, terminating link", flush=True)
    killed = coord.backend(Side.NEW).terminate_backend_pid(new_op.backend_pid)
    prepare_error = ""
    try:
        new_op.tp.prepare()
        prepare_error = "UNEXPECTED_PREPARE_SUCCESS"
    except BaseException as exc:  # noqa: BLE001 - expected connection failure
        prepare_error = f"{type(exc).__name__}: {str(exc)[:300]}"
    print(f"[fault-a] NEW prepare after link drop -> {prepare_error}", flush=True)

    _plant(
        "fault-a",
        {
            "name": "fault-a",
            "batch_id": bid,
            "expected_outcome": "ABORT",
            "flow_count": len(flows),
            "gids": {"old": spec.gids[Side.OLD], "new": spec.gids[Side.NEW]},
            "old_prepared": True,
            "new_link_terminated_pid": new_op.backend_pid,
            "terminate_result": killed,
            "new_prepare_error": prepare_error,
            "note": "old prepared then new connection dropped; no COMMIT decision",
        },
    )


def fault_a2() -> None:
    coord = _coordinator()
    run = coord.run
    bid = new_batch_id(run, 9002)
    flows = make_flows(bid, seed=102, account_prefix="fault-a2")
    spec = BatchSpec.build(run, flows, batch_id=bid, seq=9002)
    coord.plan_batch(spec)

    old_op = coord.prepare_side(spec, Side.OLD)
    new_op = coord.prepare_side(spec, Side.NEW)
    print(f"[fault-a2] both prepared old={old_op.gid} new={new_op.gid}", flush=True)

    _plant(
        "fault-a2",
        {
            "name": "fault-a2",
            "batch_id": bid,
            "expected_outcome": "ABORT",
            "flow_count": len(flows),
            "gids": {"old": spec.gids[Side.OLD], "new": spec.gids[Side.NEW]},
            "old_prepared": True,
            "new_prepared": True,
            "note": "both sides prepared; coordinator died before COMMIT decision",
        },
    )


def fault_b() -> None:
    coord = _coordinator()
    run = coord.run
    bid = new_batch_id(run, 9003)
    flows = make_flows(bid, seed=103, account_prefix="fault-b")
    spec = BatchSpec.build(run, flows, batch_id=bid, seq=9003)
    coord.plan_batch(spec)

    old_op = coord.prepare_side(spec, Side.OLD)
    new_op = coord.prepare_side(spec, Side.NEW)
    print(f"[fault-b] both prepared old={old_op.gid} new={new_op.gid}", flush=True)

    coord.mark_decision(spec, "COMMIT")
    print("[fault-b] durable COMMIT decision written on both sides", flush=True)

    coord.commit_open(old_op)
    print("[fault-b] OLD COMMIT PREPARED acknowledged", flush=True)
    coord.commit_open(new_op)
    print("[fault-b] NEW COMMIT PREPARED acknowledged (final confirmation lost to caller)",
          flush=True)

    _plant(
        "fault-b",
        {
            "name": "fault-b",
            "batch_id": bid,
            "expected_outcome": "COMMIT",
            "flow_count": len(flows),
            "gids": {"old": spec.gids[Side.OLD], "new": spec.gids[Side.NEW]},
            "old_prepared": False,
            "new_prepared": False,
            "note": "commit decision durable; both commits landed; process dies before DONE/ack",
        },
    )


def fault_collision() -> None:
    coord = _coordinator()
    run = coord.run

    # --- Batch X: raw local GID txn-777 on OLD, prepare-phase failure -> ABORT
    x_bid = new_batch_id(run, 9101)
    x_flows = make_flows(x_bid, seed=201, account_prefix="coll-x")
    x_spec = BatchSpec.build(
        run,
        x_flows,
        batch_id=x_bid,
        seq=9101,
        gid_overrides={Side.OLD: "txn-777"},
        local_no_overrides={Side.OLD: 777},
    )
    coord.plan_batch(x_spec)
    x_old = coord.prepare_side(x_spec, Side.OLD)
    print(f"[collision] X OLD prepared raw gid={x_old.gid}", flush=True)

    x_new = coord.open_side(x_spec, Side.NEW)
    coord.backend(Side.NEW).terminate_backend_pid(x_new.backend_pid)
    x_error = ""
    try:
        x_new.tp.prepare()
        x_error = "UNEXPECTED_PREPARE_SUCCESS"
    except BaseException as exc:  # noqa: BLE001
        x_error = f"{type(exc).__name__}: {str(exc)[:200]}"
    print(f"[collision] X NEW link dropped: {x_error}", flush=True)

    # --- Batch Y: same raw local GID txn-777 on NEW, COMMIT decision -> COMMIT
    y_bid = new_batch_id(run, 9102)
    y_flows = make_flows(y_bid, seed=202, account_prefix="coll-y")
    y_spec = BatchSpec.build(
        run,
        y_flows,
        batch_id=y_bid,
        seq=9102,
        gid_overrides={Side.NEW: "txn-777"},
        local_no_overrides={Side.NEW: 777},
    )
    coord.plan_batch(y_spec)
    y_old = coord.prepare_side(y_spec, Side.OLD)
    y_new = coord.prepare_side(y_spec, Side.NEW)
    print(f"[collision] Y OLD qualified={y_old.gid}; Y NEW raw gid={y_new.gid}", flush=True)

    coord.mark_decision(y_spec, "COMMIT")
    coord.commit_open(y_old)
    print("[collision] Y OLD committed; Y NEW txn-777 left prepared with COMMIT decision",
          flush=True)

    _plant(
        "collision",
        {
            "name": "collision",
            "x": {
                "batch_id": x_bid,
                "side": "old",
                "gid": "txn-777",
                "expected_outcome": "ABORT",
                "flow_count": len(x_flows),
                "new_qualified_gid": x_spec.gids[Side.NEW],
                "new_prepare_error": x_error,
            },
            "y": {
                "batch_id": y_bid,
                "side": "new",
                "gid": "txn-777",
                "expected_outcome": "COMMIT",
                "flow_count": len(y_flows),
                "old_qualified_gid": y_spec.gids[Side.OLD],
            },
            "note": "identical local GID txn-777 on both authorities for different batches/outcomes",
        },
    )


FAULT_DRIVERS = {
    "fault-a": fault_a,
    "fault-a2": fault_a2,
    "fault-b": fault_b,
    "fault-collision": fault_collision,
}
