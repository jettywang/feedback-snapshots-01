from __future__ import annotations

# Side-effect-free demo implementations. Every function is deterministic and
# only depends on its arguments, so calling it changes nothing outside SQLite.


def tax_v1(amount: float) -> float:
    """Original approved 10% levy, single-argument form."""
    return round(amount * 0.10, 2)


def tax_v2(amount: float) -> float:
    """Replacement 10% levy with a minimum-charge floor."""
    return round(max(amount * 0.10, 1.0), 2)


def tax_two_arg(amount: float, rate: float) -> float:
    """Internal-audit form that lets the reviewer supply an explicit rate."""
    return round(amount * rate, 2)


def normalize_v1(value: str) -> str:
    """Approved one-argument helper: trim surrounding whitespace."""
    return value.strip()
