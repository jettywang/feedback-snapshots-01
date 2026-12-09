"""Fixed-effective-time delayed-notification cutover over two RabbitMQ brokers.

The package is an exercise harness around pika, not part of the pika library.
The supported entry points are:

* ``python -m notifycutover.selftest`` -- offline pure-logic and in-memory
  TTL+DLX end-to-end checks;
* ``python -m notifycutover.experiment --quick`` -- live two-broker scenario
  inside the batch Linux lab (peer 0 service, peer 1 pressure).

The reusable core is :class:`notifycutover.runner.ScenarioRunner` with the
pure timing/reconciliation functions in :mod:`notifycutover.model`.
"""
from .clock import FakeClock, SystemClock
from .model import (
    AUTH_NEW,
    AUTH_OLD,
    SLO_LIMIT_MS,
    Check,
    Notification,
    SendRecord,
    Verdict,
    gate_wait_seconds,
    reconcile,
    remaining_ttl_ms,
)
from .registry import DeliveryLedger, RevocationRegistry
from .runner import ScenarioRunner, TimelineSpec, compact_spec, quick_spec

__all__ = [
    'AUTH_NEW', 'AUTH_OLD', 'Check', 'Notification', 'SendRecord', 'Verdict',
    'reconcile', 'remaining_ttl_ms', 'gate_wait_seconds', 'SLO_LIMIT_MS',
    'DeliveryLedger', 'RevocationRegistry', 'ScenarioRunner', 'TimelineSpec',
    'compact_spec', 'quick_spec', 'FakeClock', 'SystemClock',
]
