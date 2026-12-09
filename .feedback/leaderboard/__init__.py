"""Deterministic, cutover-safe leaderboard built on redis-py.

The package solves three problems that a plain ``ZSET`` (score + lexicographic
member name) cannot express across a live Redis-to-Redis migration:

1. Tied members must keep one stable, identical total order on *both* stores.
2. Pagination must stay gap/duplicate free while scores change underneath it.
3. Old clients holding page tokens issued before the cutover must get either
   the generation they paged into or an explicit, signalable expiry.

See ``.feedback/leaderboard/DESIGN.md`` for the full rationale.
"""

from .errors import (
    CursorExpired,
    LeaderboardError,
    StoreUnavailable,
    StaleGeneration,
)
from .leaderboard import Leaderboard, Page
from .manager import CutoverManager, Generation
from .tokens import Cursor

__all__ = [
    "Cursor",
    "CutoverManager",
    "CursorExpired",
    "Generation",
    "Leaderboard",
    "LeaderboardError",
    "Page",
    "StaleGeneration",
    "StoreUnavailable",
]
