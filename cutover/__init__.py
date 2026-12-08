"""Online Redis Cluster cutover drill for SS-261208-T16.

Public entry points:

* :class:`cutover.ledger.IdempotentLedger` - request-id keyed counters with
  exactly-once accounting under pipeline replays and redirects.
* :class:`cutover.fence.TopologyFence` - generation boundary for the
  ``redirect_guard`` hook of :class:`redis.cluster.NodesManager`.
* :mod:`cutover.scenario` - the three-peer concurrent acceptance drill run via
  ``python -m cutover.scenario`` inside the laboratory containers.
"""

from cutover.fence import TopologyFence
from cutover.ledger import IdempotentLedger

__all__ = ["TopologyFence", "IdempotentLedger"]
