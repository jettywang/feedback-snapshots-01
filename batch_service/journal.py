"""Ordered observation log for the gated startup chain.

Every meaningful step of a generation launch is recorded with a global sequence
number and a monotonic timestamp.  The acceptance matrix uses this log to prove
the ordering guarantees (for example that a first consumption start of the new
generation happens only after the old generation's resource was closed).
"""

from __future__ import annotations

import itertools
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class Record:
    """One ordered event in a :class:`Journal`."""

    seq: int
    elapsed_ms: float
    phase: str
    case: str
    epoch: int | None
    resource_id: str | None
    actor: str
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)


class Journal:
    """A append-only, sequence-numbered timeline shared by one backend run."""

    def __init__(self) -> None:
        self._records: list[Record] = []
        self._seq = itertools.count()
        self._origin = time.perf_counter()

    @property
    def records(self) -> tuple[Record, ...]:
        return tuple(self._records)

    def add(
        self,
        phase: str,
        *,
        case: str = "",
        epoch: int | None = None,
        resource_id: str | None = None,
        actor: str = "",
        detail: str = "",
        **data: Any,
    ) -> Record:
        record = Record(
            seq=next(self._seq),
            elapsed_ms=(time.perf_counter() - self._origin) * 1000.0,
            phase=phase,
            case=case,
            epoch=epoch,
            resource_id=resource_id,
            actor=actor,
            detail=detail,
            data=data,
        )
        self._records.append(record)
        return record

    def for_case(self, case: str) -> tuple[Record, ...]:
        return tuple(record for record in self._records if record.case == case)

    def phases(self, case: str | None = None, *, epoch: int | None = None) -> list[str]:
        return [
            record.phase
            for record in self._records
            if (case is None or record.case == case)
            and (epoch is None or record.epoch == epoch)
        ]

    def last(
        self, phase: str, *, case: str | None = None, epoch: int | None = None
    ) -> Record | None:
        for record in reversed(self._records):
            if record.phase != phase:
                continue
            if case is not None and record.case != case:
                continue
            if epoch is not None and record.epoch != epoch:
                continue
            return record

        return None

    def seq_of(
        self, phase: str, *, case: str | None = None, epoch: int | None = None
    ) -> int | None:
        record = self.last(phase, case=case, epoch=epoch)
        return record.seq if record is not None else None
