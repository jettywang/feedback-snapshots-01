"""Pure fair-priority scheduling policy.

Kombu encodes one logical queue as one Redis list per priority step
(``queue`` for step 0 and ``queue<sep><step>`` for the others) and the stock
pop script scans those lists in *ascending* step order, i.e. lowest band
first.  Under a continuous low-band backlog a new urgent message therefore
waits behind every low message; a naive high-first scan produces the opposite
starvation for the low band.

This policy chooses the band to pop *before* each pop by combining:

1. urgency (higher Kombu priority step first) for healthy new work, and
2. aging: the oldest message in a lower band whose wait crosses
   ``promote_after_ms`` is promoted ahead of the urgent bands, and
3. a fair slice: after ``fair_slice_streak`` consecutive high-band pops a
   non-empty lower band is served once even before the aging threshold.

The policy is intentionally pure so it can be unit-tested without Redis.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BandView:
    """Snapshot of one priority band at pop time."""

    canonical_index: int
    step: int
    key: str
    depth: int
    oldest_age_ms: float | None = None

    @property
    def rank(self) -> int:
        """0 = lowest band, larger = more urgent."""
        return self.canonical_index

    @property
    def nonempty(self) -> bool:
        return self.depth > 0


@dataclass
class FairnessDecision:
    order: list[int]
    chosen: int
    reason: str
    high_streak: int


class FairnessPolicy:
    def __init__(self, promote_after_ms: float = 500.0,
                 fair_slice_streak: int = 2):
        self.promote_after_ms = float(promote_after_ms)
        self.fair_slice_streak = int(fair_slice_streak)

    def decide(self, bands: list[BandView], high_streak: int = 0) -> FairnessDecision:
        """Return canonical band indices in pop-preference order.

        The first index is the band the caller should place first in the
        pop script's KEYS; the script skips empty lists itself, but the chosen
        band is always non-empty by construction.
        """
        live = [b for b in bands if b.nonempty]
        if not live:
            order = [b.canonical_index for b in sorted(bands, key=lambda b: -b.rank)]
            return FairnessDecision(order, order[0] if order else 0,
                                    'empty', high_streak)

        # 1) Aging promotion: the longest-waiting starved lower band wins.
        starved = [
            b for b in live
            if b.oldest_age_ms is not None and b.oldest_age_ms >= self.promote_after_ms
        ]
        if starved:
            chosen = max(starved, key=lambda b: (b.oldest_age_ms or 0.0, b.rank))
            reason = 'aging-promotion'
        elif high_streak >= self.fair_slice_streak:
            # 2) Fair slice: give a lower band one turn after a high run.
            lower = [b for b in live if b.rank < max(x.rank for x in live)]
            if lower:
                chosen = min(lower, key=lambda b: b.rank)
                reason = 'fair-slice'
            else:
                chosen = max(live, key=lambda b: b.rank)
                reason = 'urgent-first'
        else:
            # 3) Healthy traffic: highest priority first.
            chosen = max(live, key=lambda b: b.rank)
            reason = 'urgent-first'

        rest = [b for b in live if b.canonical_index != chosen.canonical_index]
        # Remaining bands: urgent first, but aging candidates keep their age
        # advantage by sorting on effective score.
        rest.sort(key=lambda b: (
            1 if (b.oldest_age_ms is not None
                  and b.oldest_age_ms >= self.promote_after_ms) else 0,
            b.rank,
            b.oldest_age_ms or 0.0,
        ), reverse=True)
        order = [chosen.canonical_index] + [b.canonical_index for b in rest]
        # Include empty bands at the end so the key permutation stays complete.
        empties = [b.canonical_index for b in bands if not b.nonempty]
        order.extend(i for i in empties if i not in order)

        new_streak = high_streak + 1 if chosen.rank >= 2 else 0
        return FairnessDecision(order=order, chosen=chosen.canonical_index,
                                reason=reason, high_streak=new_streak)


def fair_order(bands: list[BandView], promote_after_ms: float = 500.0,
               fair_slice_streak: int = 2, high_streak: int = 0) -> FairnessDecision:
    return FairnessPolicy(promote_after_ms, fair_slice_streak).decide(
        bands, high_streak=high_streak)
