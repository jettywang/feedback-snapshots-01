"""Priority-preserving Redis cutover drill for Kombu.

This package is the reference implementation for task FB-20261209-SS-T26.
It adds four coordinated mechanisms on top of Kombu's Redis transport:

* :mod:`priority_cutover_lab.policy` / :mod:`fair_transport` - an
  aging-aware fair priority schedule for Kombu's per-band Redis lists, so
  healthy urgent work jumps the low backlog (P99 < 150 ms) while already
  queued low-priority work is promoted within the 2 s budget.
* :mod:`cutover` - a dual-Redis publisher with bounded retries and phase
  routing (old -> dual -> new -> rollback) that never drops a publish.
* :mod:`state` - a Redis-backed business-key claim / effect ledger and a
  queryable terminal-state registry (succeeded / requeued / dead).
* :mod:`consumer` / :mod:`drill` / :mod:`acceptance` - independent consumer
  replicas, the end-to-end drill and the acceptance checker.

Run the acceptance checker against two disposable local Redis servers:

    .venv/bin/python -m priority_cutover_lab.acceptance full

Or inside the Linux laboratory with the provisioned ``LAB_OLD_*`` /
``LAB_NEW_*`` endpoints:

    python -m priority_cutover_lab.acceptance live
"""

from .config import Endpoint, LabConfig, load_config
from .state import StateStore, ClaimResult
from .policy import FairnessPolicy, BandView, fair_order

__all__ = [
    'Endpoint', 'LabConfig', 'load_config',
    'StateStore', 'ClaimResult',
    'FairnessPolicy', 'BandView', 'fair_order',
    'register_fair_transport',
]

__version__ = '1.0.0'


def register_fair_transport():
    """Register the ``pclredis`` alias that uses the fair priority channel."""
    from kombu.transport import TRANSPORT_ALIASES

    TRANSPORT_ALIASES.setdefault(
        'pclredis',
        'priority_cutover_lab.fair_transport:FairRedisTransport',
    )
    return 'pclredis'
