"""Fast broker-admin path self-check used before the long drill.

Verifies the Management API entity routes (vhost-first) by declaring a queue
through Kombu, reading it back through BrokerAdmin, observing a live consumer
count, and deleting the topology.  Exits non-zero on any mismatch.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cutover_lab.admin import BrokerAdmin  # noqa: E402
from cutover_lab.config import load_config  # noqa: E402
from cutover_lab.ledger import DeliveryLedger  # noqa: E402
from cutover_lab.runtime import ConsumerReplica  # noqa: E402
from cutover_lab.topology import QueueProbe, declare_exchange, declare_queue  # noqa: E402


def main() -> int:
    config = load_config(run_id="adminsmoke", events=8)
    name = config.indep_queue("probe")
    admin = BrokerAdmin(config.old)
    print(f"[admin-smoke] endpoint={config.old.mgmt_base} queue={name}")

    declare_exchange(config.old, config.exchange_name)
    declare_queue(config.old, name, config.exchange_name)
    time.sleep(0.3)

    queue = admin.get_queue(name)
    if queue is None:
        print("[admin-smoke] FAIL: get_queue returned None after AMQP declare")
        return 1
    print(f"[admin-smoke] get_queue OK: name={queue.get('name')} durable={queue.get('durable')}")

    bound = admin.bound_queue_names(config.exchange_name)
    if name not in bound:
        print(f"[admin-smoke] FAIL: binding not visible; bound={sorted(bound)}")
        return 1
    print("[admin-smoke] binding visible via /api/bindings")

    ledger = DeliveryLedger(role="adminsmoke", run_dir=config.run_dir)
    replica = ConsumerReplica(
        role_key="adminsmoke", replica_id="O1", endpoint=config.old,
        queue_name=name, exchange_name=config.exchange_name, ledger=ledger,
    )
    probe = QueueProbe(config.old)
    replica.start()
    try:
        if not probe.wait_consumers(name, 1, timeout=15):
            print(f"[admin-smoke] FAIL: AMQP consumer count not observed; stats={probe.stats(name)}; "
                  f"replica_error={replica.error}")
            return 1
        print(f"[admin-smoke] consumer observed via AMQP passive declare: stats={probe.stats(name)}")
    finally:
        replica.stop()
        probe.close()

    if not admin.delete_queue(name):
        print("[admin-smoke] FAIL: delete_queue returned False")
        return 1
    if not admin.delete_exchange(config.exchange_name):
        print("[admin-smoke] FAIL: delete_exchange returned False")
        return 1
    time.sleep(0.3)
    if admin.get_queue(name) is not None:
        print("[admin-smoke] FAIL: queue still present after delete")
        return 1
    print("[admin-smoke] delete paths OK; ADMIN_SMOKE_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
