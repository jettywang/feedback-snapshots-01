"""Derived paths, the append-only handoff journal and grant-interval views."""

from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path
from typing import Any, Final, Literal, NamedTuple

#: Backends a handoff routes between: the legacy file lock and the SQLite database lock.
Backend = Literal["legacy", "sqlite"]

#: Record kinds written to the journal.
RECORD_TRANSITION: Final[str] = "transition"
RECORD_PRECHECK: Final[str] = "precheck"
RECORD_INTENT: Final[str] = "intent"
RECORD_ACQUIRE: Final[str] = "acquire"
RECORD_RELEASE: Final[str] = "release"
RECORD_ABORT: Final[str] = "abort"


class HandoffLayout:
    """
    The paths coordinating one ledger's backend handoff.

    Every derived name sits next to the ledger, so moving or removing the ledger's directory moves
    the whole handoff with it.

    :param ledger: path of the resource the lock protects
    """

    def __init__(self, ledger: str | os.PathLike[str]) -> None:
        self.ledger = Path(ledger)

    def _derived(self, suffix: str) -> Path:
        return self.ledger.with_name(f"{self.ledger.name}{suffix}")

    @property
    def legacy_lock(self) -> Path:
        """The lock file the legacy backend grants on."""
        return self._derived(".lock")

    @property
    def sqlite_db(self) -> Path:
        """The database the SQLite backend grants on."""
        return self._derived(".db")

    @property
    def state_file(self) -> Path:
        """The persisted handoff state and the basis it rests on."""
        return self._derived(".handoff.json")

    @property
    def journal_file(self) -> Path:
        """The append-only record of transitions, prechecks and grants."""
        return self._derived(".journal.jsonl")

    @property
    def guard_lock(self) -> Path:
        """The lock file serializing state transitions and journal appends."""
        return self._derived(".guard")


class GrantInterval(NamedTuple):
    """One recorded grant, from its acquire record to its release record."""

    grant: str
    backend: str
    holder: str
    acquire_seq: int
    release_seq: int | None


class HandoffJournal:
    """
    Append-only JSON-lines log beside the ledger.

    It records why each state was entered (the basis of precheck failures, candidacy and the final
    switch) and every acquire and release on either backend, so a later reader can verify that no
    two grants overlapped.

    :param layout: the ledger's handoff layout
    """

    def __init__(self, layout: HandoffLayout) -> None:
        self.layout = layout

    def records(self) -> list[dict[str, Any]]:  # simplint: ignore[imprecise-annotation]  # JSON is heterogeneous
        """All records in journal order, oldest first."""
        try:
            text = self.layout.journal_file.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    def append(self, kind: str, **fields: Any) -> dict[str, Any]:  # simplint: ignore[imprecise-annotation]
        """
        Append a record and return it. The caller must hold the layout's guard lock, which makes
        the sequence numbers race-free.

        :param kind: one of the ``RECORD_*`` kinds
        :param fields: record payload
        """
        record: dict[str, Any] = {"seq": len(self.records()) + 1, "time": time.time(), "kind": kind, **fields}
        with self.layout.journal_file.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def last_precheck(self) -> dict[str, Any] | None:  # simplint: ignore[imprecise-annotation]
        """The most recent precheck record, or ``None`` when no precheck ever ran."""
        for record in reversed(self.records()):
            if record["kind"] == RECORD_PRECHECK:
                return record
        return None

    def grants(self) -> list[GrantInterval]:
        """Every recorded grant, pairing its acquire and release records by grant id."""
        acquires: dict[str, dict[str, Any]] = {}
        releases: dict[str, int] = {}
        for record in self.records():
            if record["kind"] == RECORD_ACQUIRE:
                acquires[record["grant"]] = record
            elif record["kind"] == RECORD_RELEASE:
                releases[record["grant"]] = record["seq"]
        return [
            GrantInterval(
                grant=grant,
                backend=acquire["backend"],
                holder=acquire["holder"],
                acquire_seq=acquire["seq"],
                release_seq=releases.get(grant),
            )
            for grant, acquire in acquires.items()
        ]

    def unresolved_legacy(self) -> list[str]:
        """
        Ids the legacy backend may still be acting on: announced intents with no acquire or abort
        yet, and grants with no release yet. The switch may only be approved while this is empty.
        """
        open_intents: dict[str, None] = {}
        open_grants: dict[str, None] = {}
        for record in self.records():
            kind = record["kind"]
            if kind == RECORD_INTENT and record["backend"] == "legacy":
                open_intents[record["intent"]] = None
            elif kind == RECORD_ABORT:
                open_intents.pop(record["intent"], None)
            elif kind == RECORD_ACQUIRE:
                if record["backend"] == "legacy":
                    open_grants[record["grant"]] = None
                if (intent := record.get("intent")) is not None:
                    open_intents.pop(intent, None)
            elif kind == RECORD_RELEASE:
                open_grants.pop(record["grant"], None)
        return [*open_intents, *open_grants]

    def overlaps(self) -> list[tuple[GrantInterval, GrantInterval]]:
        """
        Pairs of grants whose journal intervals intersect. A grant without a release record yet
        counts as held indefinitely, so a live grant overlaps any later one.
        """
        found: list[tuple[GrantInterval, GrantInterval]] = []
        intervals = self.grants()
        for index, first in enumerate(intervals):
            first_end = math.inf if first.release_seq is None else first.release_seq
            for second in intervals[index + 1 :]:
                second_end = math.inf if second.release_seq is None else second.release_seq
                if first.acquire_seq < second_end and second.acquire_seq < first_end:
                    found.append((first, second))
        return found


__all__ = [
    "RECORD_ABORT",
    "RECORD_ACQUIRE",
    "RECORD_INTENT",
    "RECORD_PRECHECK",
    "RECORD_RELEASE",
    "RECORD_TRANSITION",
    "Backend",
    "GrantInterval",
    "HandoffJournal",
    "HandoffLayout",
]
