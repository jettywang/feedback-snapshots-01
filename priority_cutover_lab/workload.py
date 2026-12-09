"""Deterministic workload definition for the T26 cutover drill."""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from .config import CLASS_PRIORITY


@dataclass
class TaskSpec:
    biz: str
    kind: str
    priority_class: str
    seq: int
    work_ms: float = 2.0
    fail_first: bool = False
    poison: bool = False
    max_attempts: int = 2
    duplicate_of: str | None = None

    @property
    def priority(self) -> int:
        return CLASS_PRIORITY[self.priority_class]

    def body(self) -> dict:
        return {
            'biz': self.biz,
            'kind': self.kind,
            'seq': self.seq,
            'work_ms': self.work_ms,
            'fail_first': self.fail_first,
            'poison': self.poison,
            'max_attempts': self.max_attempts,
        }


@dataclass
class WorkloadPlan:
    run_id: str
    seed_low: int = 40
    background_low: int = 24
    normal_slow: int = 24
    urgent_mixed: int = 96
    urgent_bench: int = 80
    duplicates: int = 12
    fail_once: int = 6
    poison: int = 2
    rollback: int = 12
    seed_low_work_ms: float = 22.0
    low_work_ms: float = 8.0
    normal_work_ms: float = 45.0
    urgent_work_ms: float = 2.0
    rng_seed: int | None = None
    tasks: list[TaskSpec] = field(default_factory=list)
    duplicate_bizs: list[str] = field(default_factory=list)

    def build(self) -> 'WorkloadPlan':
        rng = random.Random(self.rng_seed if self.rng_seed is not None
                            else self.run_id)
        seq = 0

        def add(biz, kind, cls, **kw) -> TaskSpec:
            nonlocal seq
            seq += 1
            spec = TaskSpec(biz=biz, kind=kind, priority_class=cls, seq=seq, **kw)
            self.tasks.append(spec)
            return spec

        # Already-queued low-priority backlog seeded on the old generation.
        for i in range(self.seed_low):
            add(f'{self.run_id}-lowseed-{i:03d}', 'low-seed', 'low',
                work_ms=self.seed_low_work_ms)
        # Background low tasks during the migration window.
        for i in range(self.background_low):
            add(f'{self.run_id}-low-{i:03d}', 'low', 'low',
                work_ms=self.low_work_ms)
        # Slow normal tasks occupy consumers ("慢队列").
        for i in range(self.normal_slow):
            add(f'{self.run_id}-normal-{i:03d}', 'normal-slow', 'normal',
                work_ms=self.normal_work_ms)
        # Mixed-traffic urgent bursts during dual/new phases.
        for i in range(self.urgent_mixed):
            add(f'{self.run_id}-urgent-{i:03d}', 'urgent', 'urgent',
                work_ms=self.urgent_work_ms)
        # Dedicated healthy urgent P99 benchmark after the cutover settles.
        for i in range(self.urgent_bench):
            add(f'{self.run_id}-ubench-{i:03d}', 'urgent-bench', 'urgent',
                work_ms=self.urgent_work_ms)
        # Deterministic re-delivery cases.
        for i in range(self.fail_once):
            add(f'{self.run_id}-failonce-{i:02d}', 'fail-once', 'normal',
                work_ms=1.0, fail_first=True, max_attempts=3)
        for i in range(self.poison):
            add(f'{self.run_id}-poison-{i:02d}', 'poison', 'normal',
                work_ms=1.0, poison=True, max_attempts=2)
        # Rollback window tasks.
        for i in range(self.rollback):
            cls = 'urgent' if i % 4 == 0 else 'normal'
            add(f'{self.run_id}-rollback-{i:02d}', 'rollback', cls,
                work_ms=3.0)

        # Extra duplicate publish calls (same business number, new message id).
        unique = [t.biz for t in self.tasks]
        self.duplicate_bizs = [
            unique[rng.randrange(len(unique))] for _ in range(self.duplicates)
        ]
        return self

    @property
    def unique_bizs(self) -> list[str]:
        return [t.biz for t in self.tasks]

    def by_kind(self, kind: str) -> list[TaskSpec]:
        return [t for t in self.tasks if t.kind == kind]
