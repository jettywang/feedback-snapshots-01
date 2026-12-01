"""Confirmation ledger for investigator sign-off on read records.

The ledger is keyed by the selection-scoped ``record_id`` (deterministic for a
fixed review + checklist item), so a re-run after a missing-page recovery
re-attaches every earlier confirmation instead of losing it.  Two files are
kept next to each other:

* ``confirmations.json`` -- atomically rewritten snapshot keyed by record id
  (what tools and the preview read);
* ``confirmations.events.jsonl`` -- append-only event log (audit trail).

A confirmation binds the record to ``page_uid`` and to the source/text
hashes observed at confirmation time.  When a later run attaches it, the
current hashes are re-checked and the result is carried as ``recheck``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .identity import SCHEMA_CONFIRMATION, now_iso


class ConfirmationLedger:
    def __init__(self, store_path: str | Path) -> None:
        self.store_path = Path(store_path)
        self.events_path = self.store_path.with_name("confirmations.events.jsonl")
        self._confirmations: dict[str, dict[str, Any]] = self._load_snapshot()

    @classmethod
    def for_directory(cls, directory: str | Path, name: str = "confirmations.json") -> "ConfirmationLedger":
        return cls(Path(directory) / name)

    def _load_snapshot(self) -> dict[str, dict[str, Any]]:
        if not self.store_path.exists():
            return {}
        data = json.loads(self.store_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema") != SCHEMA_CONFIRMATION + "-store":
            raise ValueError(f"unrecognized confirmation store: {self.store_path}")
        entries = data.get("confirmations")
        if not isinstance(entries, dict):
            raise ValueError(f"confirmation store has no 'confirmations' object: {self.store_path}")
        return entries

    def _append_event(self, event: dict[str, Any]) -> None:
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        with self.events_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")

    def save(self) -> None:
        """Atomically write the snapshot (temp file + replace)."""
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": SCHEMA_CONFIRMATION + "-store",
            "updated_at": now_iso(),
            "count": len(self._confirmations),
            "confirmations": self._confirmations,
        }
        temporary = self.store_path.with_name(self.store_path.name + ".tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, self.store_path)

    def confirm(
        self,
        record: dict[str, Any],
        reviewer: str,
        *,
        note: str = "",
        verdict: str = "confirmed",
        at: str | None = None,
    ) -> dict[str, Any]:
        """Confirm one successful record.

        The first confirmation for a ``record_id`` is preserved unchanged;
        repeated confirmations append an event and return the original entry
        (so recovery re-runs cannot overwrite earlier sign-off timestamps).
        """
        if record.get("status") != "ok":
            raise ValueError("only successful page records can be confirmed")
        identity = record["identity"]
        digest = record["extraction"]
        record_id = identity["record_id"]
        timestamp = at or now_iso()

        if record_id in self._confirmations:
            self._append_event(
                {
                    "event": "reconfirm-ignored",
                    "record_id": record_id,
                    "reviewer": reviewer,
                    "at": timestamp,
                    "note": note,
                }
            )
            return dict(self._confirmations[record_id])

        entry = {
            "schema": SCHEMA_CONFIRMATION,
            "record_id": record_id,
            "page_uid": identity["page_uid"],
            "review_id": identity["review_id"],
            "item_id": identity["item_id"],
            "seq": record.get("seq"),
            "source_id": identity["source_id"],
            "source_sha256": identity["source_sha256"],
            "page_number": identity["page_number"],
            "content_sha256": digest["content_sha256"],
            "reviewer": reviewer,
            "verdict": verdict,
            "note": note,
            "confirmed_at": timestamp,
        }
        self._confirmations[record_id] = entry
        self._append_event({"event": "confirm", **entry})
        self.save()
        return dict(entry)

    def get(self, record_id: str) -> dict[str, Any] | None:
        entry = self._confirmations.get(record_id)
        return dict(entry) if entry is not None else None

    def attach(self, record: dict[str, Any]) -> dict[str, Any] | None:
        """Return a confirmation copy with current-run hash recheck, or None."""
        entry = self.get(record["identity"]["record_id"])
        if entry is None:
            return None
        recheck = {
            "page_uid_matches": entry["page_uid"] == record["identity"]["page_uid"],
            "content_hash_matches": entry["content_sha256"] == record["extraction"]["content_sha256"],
            "source_hash_matches": entry["source_sha256"] == record["identity"]["source_sha256"],
        }
        attached = dict(entry)
        attached["recheck"] = recheck
        # The stable read object is the physical page (source id + actual page
        # number + extracted text).  A recovered/expanded document may get a
        # new whole-file sha256 while its earlier pages stay byte-identical in
        # content, so source_hash_matches is reported as a version signal
        # rather than required for page-level cross-verification.
        attached["page_object_stable"] = (
            recheck["page_uid_matches"] and recheck["content_hash_matches"]
        )
        attached["recheck_ok"] = attached["page_object_stable"]
        return attached

    def all(self) -> dict[str, dict[str, Any]]:
        return {key: dict(value) for key, value in self._confirmations.items()}

    def __len__(self) -> int:
        return len(self._confirmations)
