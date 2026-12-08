"""Batch-switch sqlite-utils-managed field databases to WAL.

Design contract
---------------
* Every database gets its own receipt file under ``<state-dir>/receipts/``.
* A receipt is only written as ``confirmed`` after the pragma call *and* a
  fresh independent connection reports ``journal_mode == 'wal'`` together
  with header format versions 2/2.
* Locked attempts are recorded truthfully as ``busy`` (with the SQLite error)
  and the batch continues with the remaining databases.
* If the process dies after the mode change is durable but before the
  confirmed receipt is written, the next run observes the real mode and only
  completes the missing receipt (``reconciled``); it never re-applies data
  changes.
* Re-running against fully confirmed databases is a no-op that leaves the
  receipt bytes untouched.

Fault injection (drill only): ``FIELD_WAL_FAULT=crash-after-switch:<db_id>``
makes the process exit with code 137 via ``os._exit`` immediately after the
target database's pragma readback shows ``wal`` and before its confirmed
receipt is persisted.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from .receipts import (
    RECEIPT_SCHEMA,
    OUTCOME_ALREADY_CONFIRMED,
    OUTCOME_BUSY,
    OUTCOME_FAILED,
    OUTCOME_RECONCILED,
    OUTCOME_SWITCHED,
    ReceiptStore,
    STATE_BUSY,
    STATE_CONFIRMED,
    STATE_FAILED,
    STATE_SWITCHING,
    atomic_write_json,
    change_id_for,
    new_receipt_id,
    now_iso,
    probe_journal_mode,
)

FAULT_ENV_VAR = "FIELD_WAL_FAULT"
CRASH_EXIT_CODE = 137


class MaintenanceError(RuntimeError):
    pass


def _parse_db_spec(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        raise argparse.ArgumentTypeError(
            f"--db expects ID=PATH, got {spec!r} (e.g. --db site-a=/var/lib/site-a.db)"
        )
    db_id, raw_path = spec.split("=", 1)
    db_id = db_id.strip()
    raw_path = raw_path.strip()
    if not db_id or not raw_path:
        raise argparse.ArgumentTypeError(f"invalid --db spec {spec!r}")
    return db_id, Path(raw_path).expanduser()


def _load_manifest(path: Path) -> list[tuple[str, Path]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    databases = payload.get("databases", payload if isinstance(payload, list) else [])
    specs: list[tuple[str, Path]] = []
    for item in databases:
        specs.append((str(item["id"]), Path(str(item["path"])).expanduser()))
    return specs


def _is_lock_error(exc: BaseException) -> bool:
    if isinstance(exc, sqlite3.OperationalError):
        message = str(exc).lower()
        return "locked" in message or "busy" in message
    return False


def _new_receipt(db_id: str, db_path: Path, target_mode: str) -> dict[str, Any]:
    timestamp = now_iso()
    return {
        "schema": RECEIPT_SCHEMA,
        "db_id": db_id,
        "db_path": str(db_path.resolve()),
        "change_id": change_id_for(db_path),
        "target_journal_mode": target_mode,
        "state": STATE_SWITCHING,
        "receipt_id": new_receipt_id(),
        "created_at": timestamp,
        "updated_at": timestamp,
        "confirmed_at": None,
        "pid": os.getpid(),
        "attempts": [],
        "verification": None,
        "recovery": None,
    }


def _confirm_receipt(
    store: ReceiptStore,
    receipt: dict[str, Any],
    verification: dict[str, Any],
    *,
    recovery: dict[str, Any] | None = None,
) -> None:
    receipt["state"] = STATE_CONFIRMED
    receipt["confirmed_at"] = now_iso()
    receipt["verification"] = verification
    if recovery is not None:
        receipt["recovery"] = recovery
    store.save_receipt(receipt)


def _switch_one(
    store: ReceiptStore,
    db_id: str,
    db_path: Path,
    receipt: dict[str, Any],
    *,
    busy_timeout_ms: int,
    attempt_index: int,
    fault_db_id: str | None,
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Run one pragma attempt.

    Returns ``(success, verification, error_text)``.  On the injected fault
    the process never returns.
    """
    started = now_iso()
    attempt: dict[str, Any] = {
        "seq": attempt_index,
        "phase": "PRAGMA journal_mode=wal",
        "started_at": started,
        "finished_at": None,
        "requested": "wal",
        "busy_timeout_ms": busy_timeout_ms,
        "observed": None,
        "ok": False,
        "error": None,
        "pid": os.getpid(),
    }
    receipt["attempts"].append(attempt)
    receipt["state"] = STATE_SWITCHING
    store.save_receipt(receipt)

    import sqlite_utils  # local import keeps module import cheap

    db = sqlite_utils.Database(str(db_path))
    try:
        db.conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        db.enable_wal()
        observed = db.journal_mode
        attempt["observed"] = observed
        attempt["finished_at"] = now_iso()
        store.append_event(
            {"event": "pragma_observed", "db_id": db_id, "seq": attempt_index,
             "observed": observed}
        )

        if fault_db_id == db_id and observed == "wal":
            store.append_event(
                {
                    "event": "fault_crash_before_receipt",
                    "db_id": db_id,
                    "fault": FAULT_ENV_VAR,
                    "observed": observed,
                    "detail": "switch durable at database level; confirmed receipt not yet written",
                }
            )
            print(
                f"FAULT_INJECTED crash-after-switch db={db_id} "
                f"observed={observed} before confirmed receipt",
                flush=True,
            )
            os._exit(CRASH_EXIT_CODE)

        db.close()
    except sqlite3.Error as exc:
        attempt["finished_at"] = now_iso()
        attempt["error"] = f"{type(exc).__name__}: {exc}"
        store.save_receipt(receipt)
        store.append_event(
            {"event": "pragma_attempt_error", "db_id": db_id,
             "seq": attempt_index, "error": attempt["error"],
             "lock_like": _is_lock_error(exc)}
        )
        try:
            db.close()
        except Exception:
            pass
        return False, None, attempt["error"]
    except Exception as exc:  # never leave the batch without a receipt trail
        attempt["finished_at"] = now_iso()
        attempt["error"] = f"{type(exc).__name__}: {exc}"
        store.save_receipt(receipt)
        try:
            db.close()
        except Exception:
            pass
        return False, None, attempt["error"]

    verification = probe_journal_mode(db_path, busy_timeout_ms=max(busy_timeout_ms, 1000))
    attempt["ok"] = bool(verification.get("ok"))
    if not verification.get("ok"):
        attempt["error"] = verification.get("error") or (
            f"readback mode {verification.get('journal_mode')!r} != 'wal'"
        )
        store.save_receipt(receipt)
        store.append_event(
            {"event": "readback_mismatch", "db_id": db_id,
             "seq": attempt_index, "verification": verification}
        )
        return False, verification, attempt["error"]

    store.save_receipt(receipt)
    return True, verification, None


def apply_database(
    store: ReceiptStore,
    db_id: str,
    db_path: Path,
    *,
    busy_timeout_ms: int,
    attempts: int,
    retry_delay_ms: int,
    fault_db_id: str | None,
) -> dict[str, Any]:
    """Drive the state machine for one database; returns the outcome record."""
    db_path = db_path.expanduser()
    if not db_path.exists():
        receipt = store.load_receipt(db_id) or _new_receipt(db_id, db_path, "wal")
        receipt["state"] = STATE_FAILED
        receipt["attempts"].append(
            {"seq": len(receipt["attempts"]) + 1, "started_at": now_iso(),
             "finished_at": now_iso(), "ok": False,
             "error": f"database file missing: {db_path}"}
        )
        store.save_receipt(receipt)
        store.append_event({"event": "db_missing", "db_id": db_id, "path": str(db_path)})
        return {"db_id": db_id, "outcome": OUTCOME_FAILED, "state": STATE_FAILED,
                "error": "database file missing"}

    existing = store.load_receipt(db_id)
    actual = probe_journal_mode(db_path, busy_timeout_ms=busy_timeout_ms)

    # Fast path: receipt already confirmed and the real mode is wal.
    if (
        existing is not None
        and existing.get("state") == STATE_CONFIRMED
        and existing.get("target_journal_mode") == "wal"
        and actual.get("ok")
    ):
        store.append_event({"event": "recheck_already_confirmed", "db_id": db_id,
                            "journal_mode": actual.get("journal_mode")})
        return {"db_id": db_id, "outcome": OUTCOME_ALREADY_CONFIRMED,
                "state": STATE_CONFIRMED, "receipt_id": existing.get("receipt_id"),
                "journal_mode": actual.get("journal_mode")}

    # Reconciliation: the database already is WAL.  Two sub-cases:
    #  * no receipt exists yet (first inventory of an already-WAL field DB);
    #  * a receipt exists but was never confirmed - the process was killed
    #    after the mode change landed but before the receipt was written.
    # In both cases the switch itself is complete; retry only issues the
    # missing trustworthy receipt and never re-applies data changes.
    if actual.get("ok"):
        if existing is None:
            receipt = _new_receipt(db_id, db_path, "wal")
            receipt["attempts"].append(
                {"seq": 1, "phase": "inventory_fresh_readback",
                 "started_at": now_iso(), "finished_at": now_iso(), "ok": True,
                 "observed": actual.get("journal_mode"),
                 "header_read_version": actual.get("header_read_version"),
                 "header_write_version": actual.get("header_write_version")}
            )
            _confirm_receipt(
                store,
                receipt,
                actual,
                recovery={
                    "kind": "already_wal_on_first_receipt",
                    "previous_state": None,
                    "reconciled_at": now_iso(),
                    "note": "database already reports wal when the receipt store "
                            "was first seen; the receipt records the verified state",
                },
            )
            store.append_event({"event": "receipt_adopted_existing_wal",
                                "db_id": db_id,
                                "journal_mode": actual.get("journal_mode")})
            return {"db_id": db_id, "outcome": OUTCOME_RECONCILED,
                    "state": STATE_CONFIRMED, "receipt_id": receipt["receipt_id"],
                    "journal_mode": actual.get("journal_mode"),
                    "recovered_from": None}

        receipt = existing
        previous_state = receipt.get("state")
        dangling = [a for a in receipt.get("attempts", []) if not a.get("finished_at")]
        for attempt in dangling:
            attempt["finished_at"] = now_iso()
            attempt["ok"] = True
            attempt["observed"] = actual.get("journal_mode")
            attempt["reconciled_by_readback"] = True
        receipt["attempts"].append(
            {"seq": len(receipt["attempts"]) + 1, "phase": "reconcile_fresh_readback",
             "started_at": now_iso(), "finished_at": now_iso(), "ok": True,
             "observed": actual.get("journal_mode"),
             "header_read_version": actual.get("header_read_version"),
             "header_write_version": actual.get("header_write_version")}
        )
        _confirm_receipt(
            store,
            receipt,
            actual,
            recovery={
                "kind": "wal_durable_without_confirmed_receipt",
                "previous_state": previous_state,
                "reconciled_at": now_iso(),
                "note": "fresh PRAGMA + header check prove the switch already landed; "
                        "only the receipt was missing",
            },
        )
        store.append_event({"event": "receipt_reconciled", "db_id": db_id,
                            "previous_state": previous_state,
                            "journal_mode": actual.get("journal_mode")})
        return {"db_id": db_id, "outcome": OUTCOME_RECONCILED, "state": STATE_CONFIRMED,
                "receipt_id": receipt["receipt_id"],
                "journal_mode": actual.get("journal_mode"),
                "recovered_from": previous_state}

    # The switch has not landed.  (Re)open the receipt and retry the pragma.
    receipt = existing or _new_receipt(db_id, db_path, "wal")
    receipt["db_path"] = str(db_path.resolve())
    receipt["change_id"] = change_id_for(db_path)
    if existing is None:
        store.save_receipt(receipt)

    last_error: str | None = None
    last_lock_like = False
    for attempt_index in range(1, max(1, attempts) + 1):
        seq = len(receipt["attempts"]) + 1
        success, verification, error_text = _switch_one(
            store, db_id, db_path, receipt,
            busy_timeout_ms=busy_timeout_ms,
            attempt_index=seq,
            fault_db_id=fault_db_id,
        )
        if success and verification is not None:
            _confirm_receipt(store, receipt, verification)
            store.append_event({"event": "receipt_confirmed", "db_id": db_id,
                                "receipt_id": receipt["receipt_id"],
                                "journal_mode": verification.get("journal_mode")})
            return {"db_id": db_id, "outcome": OUTCOME_SWITCHED,
                    "state": STATE_CONFIRMED, "receipt_id": receipt["receipt_id"],
                    "journal_mode": "wal", "attempts_used": attempt_index}
        last_error = error_text
        last_lock_like = bool(error_text and ("locked" in error_text.lower()
                                              or "busy" in error_text.lower()))
        if attempt_index < attempts and retry_delay_ms > 0:
            time.sleep(retry_delay_ms / 1000.0)

    final_state = STATE_BUSY if last_lock_like else STATE_FAILED
    receipt["state"] = final_state
    store.save_receipt(receipt)
    store.append_event({"event": "switch_not_confirmed", "db_id": db_id,
                        "state": final_state, "error": last_error})
    return {"db_id": db_id,
            "outcome": OUTCOME_BUSY if last_lock_like else OUTCOME_FAILED,
            "state": final_state, "error": last_error}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="field_wal.maintain",
        description="Batch-switch sqlite-utils databases to WAL with per-db receipts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    apply_parser = sub.add_parser("apply", help="switch every given database to WAL")
    apply_parser.add_argument("--state-dir", required=True,
                              help="directory for receipts/ and events.jsonl")
    apply_parser.add_argument("--db", dest="dbs", action="append", default=[],
                               type=_parse_db_spec,
                               help="ID=PATH for a field database (repeatable)")
    apply_parser.add_argument("--manifest", type=Path, default=None,
                              help="JSON manifest: {'databases':[{'id','path'}]}")
    apply_parser.add_argument("--target-mode", default="wal", choices=["wal"],
                              help="only wal is supported by this maintenance flow")
    apply_parser.add_argument("--busy-timeout-ms", type=int, default=5000,
                             help="SQLite busy_timeout for each pragma attempt")
    apply_parser.add_argument("--attempts", type=int, default=3,
                              help="pragma attempts per database before recording busy/failed")
    apply_parser.add_argument("--retry-delay-ms", type=int, default=1000)
    apply_parser.add_argument("--summary-out", type=Path, default=None,
                              help="write the batch outcome summary JSON here")

    status_parser = sub.add_parser("status", help="print current receipts as JSON")
    status_parser.add_argument("--state-dir", required=True)
    return parser


def _resolve_specs(args: argparse.Namespace) -> list[tuple[str, Path]]:
    specs: list[tuple[str, Path]] = list(args.dbs or [])
    if args.manifest is not None:
        specs.extend(_load_manifest(args.manifest))
    if not specs:
        raise MaintenanceError("no databases given: pass --db ID=PATH or --manifest")
    ids = [db_id for db_id, _ in specs]
    if len(set(ids)) != len(ids):
        raise MaintenanceError(f"duplicate database ids in invocation: {ids}")
    return specs


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "status":
        store = ReceiptStore(args.state_dir)
        print(json.dumps({"state_dir": str(store.state_dir),
                          "receipts": store.all_receipts()},
                         ensure_ascii=False, indent=2))
        return 0

    if args.command == "apply":
        try:
            specs = _resolve_specs(args)
        except (MaintenanceError, argparse.ArgumentTypeError, json.JSONDecodeError,
                KeyError, OSError) as exc:
            print(f"maintain: error: {exc}", file=sys.stderr)
            return 2

        store = ReceiptStore(args.state_dir)
        fault = os.environ.get(FAULT_ENV_VAR)
        fault_db_id = None
        if fault:
            prefix = "crash-after-switch:"
            if fault.startswith(prefix):
                fault_db_id = fault[len(prefix):].strip() or None
            else:
                print(f"maintain: ignoring unknown {FAULT_ENV_VAR}={fault!r}",
                      file=sys.stderr)

        run_started = now_iso()
        outcomes: list[dict[str, Any]] = []
        for db_id, db_path in specs:
            store.append_event({"event": "apply_db_start", "db_id": db_id,
                                "path": str(db_path), "pid": os.getpid()})
            outcome = apply_database(
                store, db_id, db_path,
                busy_timeout_ms=args.busy_timeout_ms,
                attempts=args.attempts,
                retry_delay_ms=args.retry_delay_ms,
                fault_db_id=fault_db_id,
            )
            outcomes.append(outcome)
            print(json.dumps(outcome, ensure_ascii=False), flush=True)

        all_confirmed = all(item["state"] == STATE_CONFIRMED for item in outcomes)
        summary = {
            "schema": "field-wal-apply-summary/1",
            "started_at": run_started,
            "finished_at": now_iso(),
            "state_dir": str(store.state_dir),
            "target_journal_mode": args.target_mode,
            "all_confirmed": all_confirmed,
            "databases": outcomes,
        }
        if args.summary_out is not None:
            atomic_write_json(args.summary_out, summary)
        print(json.dumps({"batch": "complete", "all_confirmed": all_confirmed,
                          "databases": [o["db_id"] for o in outcomes]},
                         ensure_ascii=False), flush=True)
        return 0 if all_confirmed else 3

    parser.error(f"unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
