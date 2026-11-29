"""Fixed-clock helpers shared by the diagnostic harness."""
from __future__ import annotations

import contextlib
import datetime
import types
from typing import Iterator

from unittest import mock

UTC = datetime.timezone.utc

# The handover window used by the report. Both RenewalInfo entries are in this
# narrow band, so a human comparing only dates would call them identical.
HANDOVER_NOW = datetime.datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)


class FixedClock:
    """A monotonic-by-construction clock for a scripted incident timeline."""

    def __init__(self, start: datetime.datetime = HANDOVER_NOW) -> None:
        self._now = start

    def now(self, tz: datetime.tzinfo | None = None) -> datetime.datetime:
        if tz is None:
            return self._now.replace(tzinfo=None)
        return self._now.astimezone(tz)

    def advance_to(self, moment: datetime.datetime) -> None:
        if moment < self._now:
            raise ValueError(f"timeline cannot move backwards: {moment} < {self._now}")
        self._now = moment

    @contextlib.contextmanager
    def patch(self) -> Iterator["FixedClock"]:
        """Patch the clocks consulted by both the ARI client and renewal logic.

        ``acme.client`` and ``certbot._internal.renewal`` both do
        ``import datetime`` and then call ``datetime.datetime.now(...)``.
        Patching the module-level ``datetime`` name is therefore sufficient and
        keeps the production call graph intact.
        """
        real_datetime = datetime.datetime
        clock = self

        class _DateTimeProxy:
            @staticmethod
            def now(tz=None):
                return clock.now(tz)

            @staticmethod
            def fromisoformat(value):
                return real_datetime.fromisoformat(value)

            def __getattr__(self, name):
                return getattr(real_datetime, name)

        proxy = _DateTimeProxy()
        fake_module = types.SimpleNamespace(
            datetime=proxy,
            timezone=datetime.timezone,
            timedelta=datetime.timedelta,
        )
        with mock.patch("acme.client.datetime", fake_module), \
             mock.patch("certbot._internal.renewal.datetime", fake_module), \
             mock.patch("acme.client.random.uniform", side_effect=_midpoint):
            yield self


def _midpoint(start, end):
    """Deterministic point inside an ARI window (real Certbot samples randomly)."""
    return (end - start) / 2
