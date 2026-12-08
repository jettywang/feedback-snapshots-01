"""On-call runtime controls for the SQLAlchemy compiled-query cache.

The reporting service dynamically assembles SQL of many different shapes.
One tenant can therefore produce an unbounded stream of *distinct* cache
keys, which burns CPU in statement compilation and grows the engine's
compiled cache (and thus RSS) without ever being reused.

Every function here mutates a live :class:`~sqlalchemy.engine.Engine` in
place, inside the already running process.  Nothing restarts the process
or closes pooled connections, so an open server-side cursor held by
another tenant keeps its DBAPI cursor and result set untouched.

The module only depends on the standard library and SQLAlchemy itself, so
it can be imported by an on-call REPL/signal handler attached to the
running service.
"""

from __future__ import annotations

import threading
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    MutableMapping,
    Optional,
    Tuple,
)

from sqlalchemy import util
from sqlalchemy.engine import Engine

__all__ = [
    "DEFAULT_CAPACITY",
    "DEFAULT_THRESHOLD",
    "BudgetExceeded",
    "BudgetedCache",
    "get_cache_stats",
    "cap_compiled_cache",
    "slim_compiled_cache",
    "enforce_budgets",
]

# A compiled result costs roughly 20-25 KiB of resident memory per entry
# (measured on the service workload).  An LRU cache grows to
# ``capacity * (1 + threshold)`` before pruning, so 400 * 1.5 = 600 entries
# peak ~= 14 MiB, staying inside the 16 MiB hot-cache budget with margin.
DEFAULT_CAPACITY = 400
DEFAULT_THRESHOLD = 0.5


class BudgetExceeded(RuntimeError):
    """Raised when a tenant exceeds its per-query runtime budget."""


class BudgetedCache(MutableMapping):
    """Thread-safe compiled-cache wrapper enforcing per-tenant budgets.

    The wrapper keeps the cache bounded (delegating LRU eviction to an
    underlying :class:`~sqlalchemy.util.LRUCache`) and counts how often
    each tenant actually pays for a compile (a cache miss).  Distinct-SQL
    floods therefore hit their budget quickly instead of silently consuming
    compile CPU and resident memory, while repeated healthy queries remain
    pure cache hits and run at their normal latency.

    Budgets are checked *before* a compile is allowed.  Already cached
    statements never count against the budget, so shrinking a budget never
    breaks a tenant's hot queries or an in-flight cursor: cached results and
    open DBAPI cursors are unaffected by cache replacement.
    """

    def __init__(
        self,
        capacity: int = DEFAULT_CAPACITY,
        threshold: float = DEFAULT_THRESHOLD,
        size_alert: Optional[Callable[..., None]] = None,
        budgets: Optional[Dict[str, int]] = None,
        seed: Optional[Dict[Any, Any]] = None,
    ) -> None:
        self._lru = util.LRUCache(capacity, threshold, size_alert=size_alert)
        if seed:
            for key, value in seed.items():
                self._lru[key] = value
        # tenant id -> remaining compile budget; missing => unlimited
        self._budgets: Dict[str, int] = dict(budgets or {})
        self._spent: Dict[str, int] = {tenant: 0 for tenant in self._budgets}
        # Pre-authorised (tenant, key) pairs from a cache-miss check, so the
        # actual insert after compilation is charged exactly once.
        self._authorised: Dict[Tuple[Optional[str], Any], None] = {}
        self._lock = threading.Lock()

    @property
    def capacity(self) -> int:
        return self._lru.capacity

    @property
    def size_threshold(self) -> float:
        return self._lru.size_threshold

    @property
    def budgets(self) -> Dict[str, int]:
        return dict(self._budgets)

    def set_budget(self, tenant: str, remaining: int) -> None:
        with self._lock:
            self._budgets[tenant] = remaining
            self._spent.setdefault(tenant, 0)

    def reset_budget(self, tenant: str, budget: Optional[int] = None) -> None:
        """Reset a tenant's spend counter, optionally setting a new budget."""

        with self._lock:
            if budget is None:
                budget = self._budgets.get(tenant, 0)
            self._budgets[tenant] = budget
            self._spent[tenant] = 0

    def tenant_spent(self, tenant: str) -> int:
        with self._lock:
            return self._spent.get(tenant, 0)

    def authorize_miss(self, tenant: Optional[str], key: Any) -> None:
        """Reserve budget for a compile before the compiler runs.

        SQLAlchemy calls ``cache.get(key)`` first; a ``None`` result triggers
        compilation.  Checking the budget on that miss means an over-budget
        tenant is rejected *before* spending compile CPU, rather than after.
        The reservation is consumed by the matching insert in
        ``insert_for``/``__setitem__``.
        """

        if tenant is None or tenant not in self._budgets:
            return
        with self._lock:
            if self._budgets[tenant] - self._spent[tenant] <= 0:
                raise BudgetExceeded(
                    f"tenant {tenant!r} exhausted its compile budget "
                    f"({self._budgets[tenant]} new statements); reuse "
                    f"parameterized queries instead of new SQL shapes"
                )
            self._authorised[(tenant, key)] = None

    def _charge(self, tenant: Optional[str], key: Any = None) -> None:
        if tenant is None or tenant not in self._budgets:
            return
        marker = (tenant, key)
        with self._lock:
            if marker in self._authorised:
                # Reserved at miss time; consume that reservation now.
                del self._authorised[marker]
                if self._spent[tenant] < self._budgets[tenant]:
                    self._spent[tenant] += 1
                return
            remaining = self._budgets[tenant] - self._spent[tenant]
            if remaining <= 0:
                raise BudgetExceeded(
                    f"tenant {tenant!r} exhausted its compile budget "
                    f"({self._budgets[tenant]} new statements); reuse "
                    f"parameterized queries instead of new SQL shapes"
                )
            self._spent[tenant] += 1

    def insert_for(self, tenant: Optional[str], key: Any, value: Any) -> None:
        """Insert a compiled result charged to an explicit tenant."""

        self._charge(tenant, key)
        self._lru[key] = value

    def get(self, key: Any, default: Optional[Any] = None) -> Optional[Any]:
        # LRUCache.get refreshes recency but never inserts, so no budget
        # charge happens on the lookup path.
        return self._lru.get(key, default)

    def __getitem__(self, key: Any) -> Any:
        return self._lru[key]

    def __setitem__(self, key: Any, value: Any) -> None:
        tenant = getattr(key, "_lab_tenant", None)
        self._charge(tenant, key)
        self._lru[key] = value

    def __delitem__(self, key: Any) -> None:
        del self._lru[key]

    def __iter__(self):
        return iter(self._lru)

    def __len__(self) -> int:
        return len(self._lru)

    def clear(self) -> None:
        self._lru.clear()

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            spent = dict(self._spent)
        return {
            "capacity": self.capacity,
            "size": len(self._lru),
            "high_water": self.size_threshold,
            "tenant_compiles": spent,
            "budgets": dict(self._budgets),
        }


def _size_alert_for(engine: Engine) -> Optional[Callable[..., None]]:
    current = getattr(engine, "_compiled_cache", None)
    return getattr(current, "size_alert", None) or getattr(
        getattr(current, "_lru", None), "size_alert", None
    )


def cap_compiled_cache(
    engine: Engine,
    capacity: int = DEFAULT_CAPACITY,
    threshold: float = DEFAULT_THRESHOLD,
    *,
    preserve_hot: bool = True,
    budgets: Optional[Dict[str, int]] = None,
) -> BudgetedCache:
    """Replace the engine's cache with a bounded budgeted LRU.

    Adjustment 1 for the distinct-SQL flood: the previous cache is dropped
    in a single pointer swap so its oversized contents become garbage and
    RSS is reclaimable immediately.  When ``preserve_hot`` is true the most
    recently used entries (the healthy tenant's hot statements) are carried
    over into the new cache, keeping its P99 close to baseline.

    The swap only touches ``engine._compiled_cache``; connection pools and
    any open cursors are not modified.
    """

    old = engine._compiled_cache
    seed: Dict[Any, Any] = {}
    if preserve_hot and old is not None and capacity:
        # LRUCache stores (key, value, [counter]) tuples; keep the
        # capacity-most-recent entries so hot queries stay warm.
        items = list(getattr(old, "_data", {}).items())
        if items and isinstance(next(iter(items))[1], tuple):
            ranked = sorted(
                ((key, slot[1], slot[2][0]) for key, slot in items),
                key=lambda item: item[2],
                reverse=True,
            )
            seed = {key: value for key, value, _ in ranked[:capacity]}
        else:  # pragma: no cover - defensive for plain dict caches
            seed = dict(old.items()) if hasattr(old, "items") else {}

    new_cache = BudgetedCache(
        capacity,
        threshold,
        size_alert=_size_alert_for(engine),
        budgets=budgets,
        seed=seed,
    )
    engine._compiled_cache = new_cache
    return new_cache


def slim_compiled_cache(
    engine: Engine,
    capacity: int,
    threshold: float = DEFAULT_THRESHOLD,
    *,
    budgets: Optional[Dict[str, int]] = None,
) -> BudgetedCache:
    """Shrink an already bounded cache while the workload keeps running.

    Adjustment 2 for the long-cursor phase: rebuilds the cache at a smaller
    capacity in place.  Open cursors reference their compiled statement via
    the result/connection that created them, never through this pointer, so
    they keep executing and return identical rows.
    """

    current = engine._compiled_cache
    seed: Dict[Any, Any] = {}
    existing_budgets: Dict[str, int] = {}
    if isinstance(current, BudgetedCache):
        seed = dict(current._lru)  # type: ignore[attr-defined]
        existing_budgets = current.budgets
    elif current is not None and hasattr(current, "items"):
        seed = dict(current.items())
    merged_budgets = {**existing_budgets, **(budgets or {})}

    new_cache = BudgetedCache(
        capacity,
        threshold,
        size_alert=_size_alert_for(engine),
        budgets=merged_budgets,
        seed=seed,
    )
    engine._compiled_cache = new_cache
    return new_cache


def get_cache_stats(engine: Engine) -> Dict[str, Any]:
    """Return a JSON-serialisable snapshot of the engine's cache state."""

    cache = engine._compiled_cache
    if isinstance(cache, BudgetedCache):
        return cache.stats()
    if cache is None:
        return {"disabled": True}
    return {
        "type": type(cache).__name__,
        "size": len(cache),
        "capacity": getattr(cache, "capacity", None),
        "high_water": getattr(cache, "size_threshold", None),
    }


def enforce_budgets(engine: Engine, budgets: Dict[str, int]) -> BudgetedCache:
    """Attach/refresh per-tenant compile budgets on a live engine.

    If the engine still has an unbounded/default cache it is capped first;
    otherwise the budgets are updated on the existing budgeted cache.
    """

    cache = engine._compiled_cache
    if isinstance(cache, BudgetedCache):
        for tenant, remaining in budgets.items():
            cache.set_budget(tenant, remaining)
        return cache
    return cap_compiled_cache(engine, budgets=budgets)


def mark_cache_key(key: Any, tenant: str) -> Any:
    """Tag a cache key with a tenant id for budget accounting.

    Cache keys are normally immutable tuples; the budgeted cache also
    accepts keys exposing ``_lab_tenant`` directly (see the benchmark's
    tenant cache wrapper), so most callers do not need this helper.
    """

    if isinstance(key, tuple):
        return _TenantKey(key, tenant)
    setattr(key, "_lab_tenant", tenant)
    return key


class _TenantKey(tuple):
    """Tuple cache key carrying a tenant label without changing hashing."""

    def __new__(cls, values: Iterable[Any], tenant: str) -> "_TenantKey":
        obj = super().__new__(cls, values)
        obj._lab_tenant = tenant
        return obj
