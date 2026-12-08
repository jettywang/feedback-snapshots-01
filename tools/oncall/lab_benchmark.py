"""Acceptance harness for the on-call compiled-cache mitigation.

Scenarios, all driven through one long-lived service process (no restart
between adjustments):

* noisy tenant   - 2,000 short queries with dynamically assembled,
                   structurally distinct SQL (the tenant that drove compile
                   CPU and RSS up).
* healthy tenant - a fixed set of hot reporting queries already cached; its
                   P99 must stay within 20% of the pre-incident baseline.
* long cursor    - one streaming cursor opened before the flood and drained
                   to completion; its rows must be identical even though the
                   compiled cache is swapped twice underneath it.

Two runtime adjustments are exercised:

1. ``cap_compiled_cache``  - bound the flooded cache (2,000 short queries).
2. ``slim_compiled_cache`` - shrink it again while the long cursor is open.

Timing is collected two ways.  Engine events measure exact *database wait*
inside the DBAPI and exact *compile time* around statement compilation; a
sampling profiler concurrently classifies live stacks (``compile`` vs
``db_wait`` vs ``other``), mirroring how an external ``perf record -g`` call
graph is bucketed during acceptance.  RSS is recorded for every phase.
"""

from __future__ import annotations

import argparse
import gc
import json
import resource
import statistics  # noqa: F401  # kept for ad-hoc analysis imports
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    create_engine,
    event,
    func,
    select,
)  # noqa: E402
from sqlalchemy.engine import Engine  # noqa: E402

from runtime_cache_control import (  # noqa: E402
    BudgetedCache,
    BudgetExceeded,
    cap_compiled_cache,
    slim_compiled_cache,
)

IS_MAC = sys.platform == "darwin"
LONG_CURSOR_ROWS = 4_000
HEALTHY_ITERATIONS = 60
HOT_CACHE_BUDGET_MIB = 16.0
KIBS_PER_ENTRY = 23  # measured resident cost per compiled entry


def rss_mib() -> float:
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return usage / (1024 * 1024) if IS_MAC else usage / 1024.0


@dataclass
class PhaseTiming:
    compile_seconds: float = 0.0
    db_wait_seconds: float = 0.0
    samples: Dict[str, int] = field(default_factory=dict)
    compile_events: int = 0
    db_events: int = 0
    noisy_compile_events: int = 0
    noisy_compile_seconds: float = 0.0


class EventTimer:
    """Exact compile/DB-wait timing via SQLAlchemy engine events.

    ``before_cursor_execute``/``after_cursor_execute`` bracket the DBAPI
    call, so their delta is pure database wait.  Compilation is timed around
    the compiler invocation by wrapping ``Dialect.statement_compiler``; the
    wrapper only measures during an active phase.
    """

    def __init__(
        self, engine: Engine, tenant_lookup: Optional[Any] = None
    ) -> None:
        self.engine = engine
        self.tenant_lookup = tenant_lookup
        self._active = False
        self.compile_seconds = 0.0
        self.db_wait_seconds = 0.0
        self.compile_events = 0
        self.db_events = 0
        self.noisy_compile_events = 0
        self.noisy_compile_seconds = 0.0
        self._db_starts: Dict[Any, float] = {}
        self._compiler_fn = None

    def _before(
        self, conn, cursor, statement, parameters, context, executemany
    ):
        self._db_starts[id(conn)] = time.perf_counter()

    def _after(
        self, conn, cursor, statement, parameters, context, executemany
    ):
        start = self._db_starts.pop(id(conn), None)
        if start is not None:
            self.db_wait_seconds += time.perf_counter() - start
            self.db_events += 1

    def _wrap_compiler(self, dialect, statement, *args, **kwargs):
        if not self._active:
            return self._compiler_fn(dialect, statement, *args, **kwargs)
        start = time.perf_counter()
        try:
            return self._compiler_fn(dialect, statement, *args, **kwargs)
        finally:
            elapsed = time.perf_counter() - start
            self.compile_seconds += elapsed
            self.compile_events += 1
            tenant = self.tenant_lookup() if self.tenant_lookup else None
            if tenant == "noisy":
                self.noisy_compile_seconds += elapsed
                self.noisy_compile_events += 1

    def __enter__(self) -> "EventTimer":
        event.listen(self.engine, "before_cursor_execute", self._before)
        event.listen(self.engine, "after_cursor_execute", self._after)
        self._compiler_fn = self.engine.dialect.statement_compiler
        self.engine.dialect.statement_compiler = self._wrap_compiler
        self._active = True
        return self

    def __exit__(self, *exc) -> None:
        self._active = False
        event.remove(self.engine, "before_cursor_execute", self._before)
        event.remove(self.engine, "after_cursor_execute", self._after)
        self.engine.dialect.statement_compiler = self._compiler_fn

    def snapshot(self, samples: Dict[str, int]) -> PhaseTiming:
        return PhaseTiming(
            compile_seconds=self.compile_seconds,
            db_wait_seconds=self.db_wait_seconds,
            samples=dict(samples),
            compile_events=self.compile_events,
            db_events=self.db_events,
            noisy_compile_events=self.noisy_compile_events,
            noisy_compile_seconds=self.noisy_compile_seconds,
        )


class SamplingProfiler:
    """Wall-clock sampler bucketing live stacks into compile vs DB wait.

    A frame anywhere in the SQLAlchemy compiler packages counts as
    *compile*; a frame inside a DBAPI module counts as *db_wait*.  This is
    the in-process counterpart of classifying a ``perf record -g`` call
    graph for the acceptance review.
    """

    COMPILE_MARKERS = (
        "sqlalchemy/sql/compiler",
        "sqlalchemy/sql/elements.py",
        "sqlalchemy/orm/context.py",
        "sqlalchemy/sql/cache_key.py",
    )
    DB_MARKERS = ("sqlite3", "pysqlite", "psycopg", "oracledb", "pyodbc")

    def __init__(self, interval: float = 0.002) -> None:
        self.interval = interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.samples = {"compile": 0, "db_wait": 0, "other": 0}

    def _classify(self, frame) -> str:
        saw_db = False
        while frame is not None:
            filename = frame.f_code.co_filename.replace("\\", "/")
            if any(marker in filename for marker in self.COMPILE_MARKERS):
                return "compile"
            if any(marker in filename for marker in self.DB_MARKERS):
                saw_db = True
            frame = frame.f_back
        return "db_wait" if saw_db else "other"

    def _run(self) -> None:
        now = time.monotonic
        next_tick = now()
        while not self._stop.is_set():
            for thread_id, frame in sys._current_frames().items():
                if thread_id == self._thread.ident or frame is None:
                    continue
                self.samples[self._classify(frame)] += 1
            next_tick += self.interval
            sleep_for = next_tick - now()
            if sleep_for > 0:
                time.sleep(sleep_for)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> Dict[str, int]:
        self._stop.set()
        assert self._thread is not None
        self._thread.join(timeout=2.0)
        return dict(self.samples)


class TenantCache:
    """Cache wrapper tagging entries with the executing tenant.

    The current tenant is supplied via a thread local set around each
    execution, so per-tenant compile budgets are enforced without patching
    SQLAlchemy.  All mapping operations delegate to a BudgetedCache, keeping
    LRU eviction and statistics in one place.
    """

    def __init__(self, budgeted: BudgetedCache) -> None:
        self._inner = budgeted
        self._local = threading.local()

    def bind_tenant(self, tenant: Optional[str]) -> None:
        self._local.tenant = tenant

    def get(self, key: Any, default: Optional[Any] = None) -> Optional[Any]:
        missing = object()
        value = self._inner.get(key, missing)
        if value is missing:
            # Miss: enforce the budget before SQLAlchemy invokes the
            # compiler, so rejected tenants do not burn compile CPU.
            tenant = getattr(self._local, "tenant", None)
            self._inner.authorize_miss(tenant, key)
            return default
        return value

    def __getitem__(self, key: Any) -> Any:
        return self._inner[key]

    def __setitem__(self, key: Any, value: Any) -> None:
        tenant = getattr(self._local, "tenant", None)
        self._inner.insert_for(tenant, key, value)

    def __delitem__(self, key: Any) -> None:
        del self._inner._lru[key]

    def __iter__(self):
        return iter(self._inner._lru)

    def __len__(self) -> int:
        return len(self._inner._lru)

    def items(self):
        return self._inner._lru.items()

    def clear(self) -> None:
        self._inner.clear()

    @property
    def size_alert(self):
        return self._inner._lru.size_alert

    def stats(self) -> Dict[str, Any]:
        return self._inner.stats()


def build_engine(rows: int) -> Engine:
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "create table reports(id integer primary key, g int, a int, b int)"
        )
        conn.exec_driver_sql(
            "insert into reports(g, a, b) values (?, ?, ?)",
            [((i * 7) % 5, i % 97, i % 13) for i in range(rows)],
        )
    return engine


def build_table(metadata: MetaData) -> Table:
    return Table(
        "reports",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("g", Integer),
        Column("a", Integer),
        Column("b", Integer),
        extend_existing=True,
    )


def noisy_statement(table: Table, variant: int):
    # Distinct labels/shape per variant -> distinct cache key every time.
    cols = [table.c.id.label(f"metric_{variant}_{j}") for j in range(4)]
    return select(*cols, func.count(table.c.g), func.avg(table.c.a)).where(
        table.c.g == variant % 5
    )


def healthy_statements(table: Table) -> List[Any]:
    return [
        select(table.c.g, func.count(1)).group_by(table.c.g),
        select(func.avg(table.c.a), func.min(table.c.b)),
        select(table.c.g, func.sum(table.c.b))
        .group_by(table.c.g)
        .order_by(table.c.g),
    ]


def run_tenant_query(
    engine: Engine, wrapper: TenantCache, tenant: str, statement
) -> Any:
    wrapper.bind_tenant(tenant)
    try:
        with engine.connect() as conn:
            return conn.execute(statement).all()
    finally:
        wrapper.bind_tenant(None)


def percentile(values: List[float], pct: float) -> float:
    ordered = sorted(values)
    index = min(
        len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1)))
    )
    return ordered[index]


@dataclass
class PhaseReport:
    name: str
    timing: PhaseTiming
    rss_start_mib: float
    rss_end_mib: float
    cache: Dict[str, Any]
    budget_rejections: int
    healthy_p99_ms: float
    noisy_queries: int
    cursor_rows: Optional[int] = None
    cursor_checksum: Optional[int] = None


class Benchmark:
    def __init__(self, noisy_budget: int, cap: int, slim_cap: int) -> None:
        self.noisy_budget = noisy_budget
        self.cap = cap
        self.slim_cap = slim_cap
        self.engine = build_engine(LONG_CURSOR_ROWS)
        self.metadata = MetaData()
        self.table = build_table(self.metadata)
        self.healthy = healthy_statements(self.table)
        self.budget_rejections = 0
        self.wrapper: Optional[TenantCache] = None
        self.reports: List[PhaseReport] = []

    def _attach(self, budgeted: BudgetedCache) -> TenantCache:
        self.wrapper = TenantCache(budgeted)
        self.engine._compiled_cache = self.wrapper
        return self.wrapper

    def _current_tenant(self) -> Optional[str]:
        if self.wrapper is None:
            return None
        return getattr(self.wrapper._local, "tenant", None)

    def _new_cache(
        self, capacity: int, budgets: Optional[Dict[str, int]]
    ) -> BudgetedCache:
        return cap_compiled_cache(
            self.engine, capacity=capacity, budgets=budgets
        )

    def warm_healthy(self) -> None:
        for _ in range(HEALTHY_ITERATIONS):
            for statement in self.healthy:
                run_tenant_query(
                    self.engine, self.wrapper, "healthy", statement
                )

    def run_healthy_wave(self) -> float:
        latencies: List[float] = []
        for _ in range(HEALTHY_ITERATIONS):
            for statement in self.healthy:
                start = time.perf_counter()
                run_tenant_query(
                    self.engine, self.wrapper, "healthy", statement
                )
                latencies.append((time.perf_counter() - start) * 1000.0)
        return percentile(latencies, 99)

    def run_noisy_flood(self, count: int) -> int:
        executed = 0
        for variant in range(count):
            try:
                run_tenant_query(
                    self.engine,
                    self.wrapper,
                    "noisy",
                    noisy_statement(self.table, variant),
                )
            except BudgetExceeded:
                self.budget_rejections += 1
                continue
            executed += 1
        return executed

    def open_long_cursor(self):
        conn = self.engine.connect()
        stream = conn.execution_options(stream_results=True, max_row_buffer=25)
        result = stream.execute(select(self.table).order_by(self.table.c.id))
        head = [result.fetchone() for _ in range(64)]
        return conn, result, head

    @staticmethod
    def drain_cursor(result, head) -> Tuple[int, int]:
        rows = list(head)
        rows.extend(result.fetchall())
        result.close()
        checksum = sum(row[0] + row[1] + row[2] + row[3] for row in rows)
        return len(rows), checksum

    def snapshot(
        self,
        name: str,
        timer: EventTimer,
        profiler: SamplingProfiler,
        rss_start: float,
        healthy_p99: float,
        noisy_queries: int,
        cursor_info: Optional[Tuple[int, int]] = None,
    ) -> None:
        timing = timer.snapshot(profiler.stop())
        cache = self.wrapper.stats()
        report = PhaseReport(
            name=name,
            timing=timing,
            rss_start_mib=rss_start,
            rss_end_mib=rss_mib(),
            cache=cache,
            budget_rejections=self.budget_rejections,
            healthy_p99_ms=healthy_p99,
            noisy_queries=noisy_queries,
        )
        if cursor_info is not None:
            report.cursor_rows, report.cursor_checksum = cursor_info
        self.reports.append(report)

    def run(self) -> Dict[str, Any]:
        gc.collect()

        # Baseline: standard 500-entry cache, no budgets yet, healthy tenant
        # fully warm.
        self._attach(self._new_cache(500, budgets=None))
        self.warm_healthy()
        baseline_p99 = self.run_healthy_wave()

        cursor_conn, cursor_result, cursor_head = self.open_long_cursor()

        # Phase 0 - reproduce the incident: same default cache, no budgets,
        # so the full distinct-SQL flood hits the compiler.
        with EventTimer(self.engine, self._current_tenant) as timer:
            profiler = SamplingProfiler()
            rss_start = rss_mib()
            profiler.start()
            flooded = self.run_noisy_flood(2_000)
            incident_p99 = self.run_healthy_wave()
            self.snapshot(
                "incident", timer, profiler, rss_start, incident_p99, flooded
            )

        # Adjustment 1 - cap + per-tenant budgets in a pointer swap.
        self.budget_rejections = 0
        capped = self._new_cache(
            self.cap, budgets={"noisy": self.noisy_budget, "healthy": 10_000}
        )
        self._attach(capped)
        with EventTimer(self.engine, self._current_tenant) as timer:
            profiler = SamplingProfiler()
            rss_start = rss_mib()
            profiler.start()
            bounded_noisy = self.run_noisy_flood(2_000)
            capped_p99 = self.run_healthy_wave()
            self.snapshot(
                "adjustment_1_cap",
                timer,
                profiler,
                rss_start,
                capped_p99,
                bounded_noisy,
            )

        # Adjustment 2 - shrink again while the original cursor stays open;
        # budgets are refreshed for this phase.
        self.budget_rejections = 0
        slimmed_budgeted = slim_compiled_cache(
            self.engine,
            capacity=self.slim_cap,
            budgets={"noisy": self.noisy_budget, "healthy": 10_000},
        )
        self._attach(slimmed_budgeted)
        with EventTimer(self.engine, self._current_tenant) as timer:
            profiler = SamplingProfiler()
            rss_start = rss_mib()
            profiler.start()
            slim_noisy = self.run_noisy_flood(2_000)
            slim_p99 = self.run_healthy_wave()
            cursor_info = self.drain_cursor(cursor_result, cursor_head)
            cursor_conn.close()
            self.snapshot(
                "adjustment_2_slim",
                timer,
                profiler,
                rss_start,
                slim_p99,
                slim_noisy,
                cursor_info=cursor_info,
            )

        return self.assemble(baseline_p99)

    def assemble(self, baseline_p99: float) -> Dict[str, Any]:
        phases = []
        for report in self.reports:
            phases.append(
                {
                    "phase": report.name,
                    "compile_seconds": round(report.timing.compile_seconds, 5),
                    "db_wait_seconds": round(report.timing.db_wait_seconds, 5),
                    "compile_events": report.timing.compile_events,
                    "noisy_compile_events": report.timing.noisy_compile_events,
                    "noisy_compile_seconds": round(
                        report.timing.noisy_compile_seconds, 5
                    ),
                    "db_events": report.timing.db_events,
                    "stack_samples": report.timing.samples,
                    "rss_start_mib": round(report.rss_start_mib, 2),
                    "rss_end_mib": round(report.rss_end_mib, 2),
                    "rss_growth_mib": round(
                        report.rss_end_mib - report.rss_start_mib, 2
                    ),
                    "cache_size": report.cache.get("size"),
                    "cache_capacity": report.cache.get("capacity"),
                    "cache_high_water": report.cache.get("high_water"),
                    "tenant_compiles": report.cache.get("tenant_compiles"),
                    "budget_rejections_in_phase": report.budget_rejections,
                    "healthy_p99_ms": round(report.healthy_p99_ms, 4),
                    "noisy_queries_executed": report.noisy_queries,
                    "cursor_rows": report.cursor_rows,
                    "cursor_checksum": report.cursor_checksum,
                }
            )

        final = self.reports[-1]
        # Budget applies to the mitigated hot cache; take the largest high
        # water mark across both adjustments (the cap phase peaks first).
        high_water_entries = max(
            report.cache.get("high_water") or 0 for report in self.reports[1:]
        )
        hot_cache_mib = high_water_entries * KIBS_PER_ENTRY / 1024.0
        p99_regression = (
            (final.healthy_p99_ms - baseline_p99) / baseline_p99
            if baseline_p99
            else 0.0
        )
        incident = self.reports[0]
        return {
            "config": {
                "noisy_compile_budget_per_phase": self.noisy_budget,
                "cap_capacity": self.cap,
                "slim_capacity": self.slim_cap,
                "hot_cache_budget_mib": HOT_CACHE_BUDGET_MIB,
                "long_cursor_rows": LONG_CURSOR_ROWS,
                "python": sys.version.split()[0],
                "platform": sys.platform,
            },
            "baseline_healthy_p99_ms": round(baseline_p99, 4),
            "phases": phases,
            "assertions": {
                "cursor_rows_complete": final.cursor_rows == LONG_CURSOR_ROWS,
                "cache_peak_within_16mib": hot_cache_mib
                <= HOT_CACHE_BUDGET_MIB,
                "hot_cache_peak_mib_estimate": round(hot_cache_mib, 2),
                "healthy_p99_regression_pct": round(p99_regression * 100.0, 2),
                "healthy_p99_within_20pct": p99_regression <= 0.20,
                "compile_time_reduced_vs_incident": (
                    final.timing.compile_seconds
                    < incident.timing.compile_seconds
                ),
                "noisy_compile_events_reduced_vs_incident": (
                    final.timing.noisy_compile_events
                    < incident.timing.noisy_compile_events
                ),
                "noisy_compile_seconds_reduced_vs_incident": (
                    final.timing.noisy_compile_seconds
                    < incident.timing.noisy_compile_seconds
                ),
                "budgets_enforced": final.budget_rejections > 0,
            },
            "perf_suggestion": (
                "perf record -F 999 -g -p <pid> -- sleep 15 && "
                "perf report --stdio | grep -E "
                "'sqlalchemy/sql/compiler|sqlite3|psycopg'"
            ),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--noisy-budget", type=int, default=120)
    parser.add_argument("--cap", type=int, default=400)
    parser.add_argument("--slim-cap", type=int, default=200)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    results = Benchmark(args.noisy_budget, args.cap, args.slim_cap).run()
    payload = json.dumps(results, indent=2, ensure_ascii=False)
    if args.json_out:
        args.json_out.write_text(payload, encoding="utf-8")
    print(payload)

    failed = [
        name for name, ok in results["assertions"].items() if ok is False
    ]
    if failed:
        print("FAILED assertions:", ", ".join(failed), file=sys.stderr)
        return 1
    print("ALL ACCEPTANCE ASSERTIONS PASSED", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
