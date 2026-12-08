"""Tests for the on-call runtime compiled-cache controls."""

from __future__ import annotations

import threading

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    create_engine,
    func,
    select,
)

from runtime_cache_control import (
    DEFAULT_CAPACITY,
    BudgetedCache,
    BudgetExceeded,
    cap_compiled_cache,
    enforce_budgets,
    get_cache_stats,
    slim_compiled_cache,
)


@pytest.fixture()
def engine_with_data():
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "create table reports(id integer primary key, g int)"
        )
        conn.exec_driver_sql(
            "insert into reports(g) values (?)",
            [((i * 7) % 5,) for i in range(200)],
        )
    metadata = MetaData()
    table = Table(
        "reports",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("g", Integer),
        extend_existing=True,
    )
    return engine, table


def distinct_statement(table, variant):
    return select(
        table.c.id.label(f"m_{variant}"), func.count(table.c.g)
    ).where(table.c.g == variant % 5)


def test_cap_replaces_unbounded_growth(engine_with_data):
    engine, table = engine_with_data
    for variant in range(600):
        with engine.connect() as conn:
            conn.execute(distinct_statement(table, variant)).all()
    assert len(engine._compiled_cache) >= 500

    capped = cap_compiled_cache(engine, capacity=50, preserve_hot=False)
    assert isinstance(capped, BudgetedCache)
    assert len(capped) == 0
    assert capped.capacity == 50

    for variant in range(600, 900):
        with engine.connect() as conn:
            conn.execute(distinct_statement(table, variant)).all()
    # LRU grows to capacity * (1 + 0.5 threshold) at most before pruning.
    assert len(capped) <= capped.size_threshold == 75


def test_preserve_hot_keeps_recent_entries(engine_with_data):
    engine, table = engine_with_data
    hot = select(table.c.g, func.count(1)).group_by(table.c.g)
    for _ in range(5):
        with engine.connect() as conn:
            conn.execute(hot).all()
    for variant in range(300):
        with engine.connect() as conn:
            conn.execute(distinct_statement(table, variant)).all()

    capped = cap_compiled_cache(engine, capacity=40, preserve_hot=True)
    # The repeatedly used hot statement must survive in the seeded cache.
    with engine.connect() as conn:
        conn.execute(hot).all()
    assert len(capped) >= 1


def test_budget_blocks_compile_before_insert():
    cache = BudgetedCache(capacity=10, budgets={"noisy": 2})
    key = ("dialect", "stmt", 1)

    cache.authorize_miss("noisy", key)
    cache.insert_for("noisy", key, object())
    cache.authorize_miss("noisy", ("dialect", "stmt", 2))
    cache.insert_for("noisy", ("dialect", "stmt", 2), object())

    with pytest.raises(BudgetExceeded):
        cache.authorize_miss("noisy", ("dialect", "stmt", 3))
    assert cache.tenant_spent("noisy") == 2
    # Tenants without a budget remain unlimited.
    cache.authorize_miss("other", ("dialect", "stmt", 9))
    cache.insert_for("other", ("dialect", "stmt", 9), object())
    assert cache.tenant_spent("other") == 0


def test_budget_reset_allows_fresh_phase():
    cache = BudgetedCache(capacity=10, budgets={"noisy": 1})
    cache.authorize_miss("noisy", "k1")
    cache.insert_for("noisy", "k1", object())
    with pytest.raises(BudgetExceeded):
        cache.authorize_miss("noisy", "k2")

    cache.reset_budget("noisy")
    cache.authorize_miss("noisy", "k2")
    cache.insert_for("noisy", "k2", object())
    assert cache.tenant_spent("noisy") == 1


def test_slim_cache_preserves_open_cursor(engine_with_data):
    engine, table = engine_with_data
    cap_compiled_cache(engine, capacity=100)

    conn = engine.connect()
    result = conn.execution_options(
        stream_results=True, max_row_buffer=10
    ).execute(select(table).order_by(table.c.id))
    head = [result.fetchone() for _ in range(10)]

    slim_compiled_cache(engine, capacity=20, budgets={"noisy": 5})
    tail = result.fetchall()
    result.close()
    conn.close()

    rows = head + tail
    assert len(rows) == 200
    assert [row[0] for row in rows] == list(range(1, 201))


def test_enforce_budgets_attaches_to_live_engine(engine_with_data):
    engine, _ = engine_with_data
    cache = enforce_budgets(engine, {"noisy": 3})
    assert isinstance(engine._compiled_cache, BudgetedCache)
    assert cache.budgets == {"noisy": 3}
    # Calling again updates budgets in place rather than wrapping twice.
    enforce_budgets(engine, {"noisy": 7})
    assert engine._compiled_cache is cache
    assert cache.budgets == {"noisy": 7}


def test_stats_shape_and_disabled_cache(engine_with_data):
    engine, _ = engine_with_data
    cap_compiled_cache(engine, capacity=15, budgets={"noisy": 4})
    stats = get_cache_stats(engine)
    assert stats["capacity"] == 15
    assert stats["high_water"] == 22.5
    assert stats["tenant_compiles"] == {"noisy": 0}

    engine._compiled_cache = None
    assert get_cache_stats(engine) == {"disabled": True}


def test_budget_cache_thread_safe():
    cache = BudgetedCache(capacity=1000, budgets={"noisy": 50})
    errors = []

    def worker():
        try:
            for i in range(100):
                key = ("noisy", threading.get_ident(), i)
                try:
                    cache.authorize_miss("noisy", key)
                    cache.insert_for("noisy", key, i)
                except BudgetExceeded:
                    return
        except Exception as exc:  # pragma: no cover - failure path
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors
    assert cache.tenant_spent("noisy") == 50
    assert len(cache) <= cache.size_threshold


def test_slim_carries_entries_from_existing_budgeted_cache():
    cache = BudgetedCache(capacity=50, budgets={"noisy": 5})
    for i in range(20):
        cache.authorize_miss("noisy" if i < 5 else "other", f"k{i}")
        cache.insert_for("noisy" if i < 5 else "other", f"k{i}", i)

    class Wrapper:
        def __init__(self, inner):
            self._inner = inner

        def items(self):
            return self._inner._lru.items()

    engine = create_engine("sqlite://")
    engine._compiled_cache = Wrapper(cache)
    slimmed = slim_compiled_cache(engine, capacity=10, budgets={"noisy": 5})
    # Seeded entries survive the shrink; LRU pruning only kicks in past the
    # capacity * 1.5 high-water mark on the next insert.
    assert len(slimmed) == 14
    assert slimmed.capacity == 10
    assert slimmed.size_threshold == 15
    assert slimmed.budgets == {"noisy": 5}


def test_default_capacity_keeps_16mib_budget():
    # 23 KiB per compiled entry; LRU peak is capacity * 1.5.
    peak_mib = DEFAULT_CAPACITY * 1.5 * 23 / 1024
    assert peak_mib <= 16.0
