"""Focused diagnostic: why does the consumerless backlog queue stay empty?

Reproduces aligned Phase 0-3 on ONE broker and dumps raw management state.
"""
from __future__ import annotations

import json
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kombu import Connection, Producer

from cutover_lab.admin import BrokerAdmin
from cutover_lab.config import load_config
from cutover_lab.ledger import DeliveryLedger
from cutover_lab.runtime import ConsumerReplica
from cutover_lab.topology import declare_exchange, declare_queue, durable_queue, fanout_exchange


def main() -> int:
    rid = "diag" + uuid.uuid4().hex[:6]
    cfg = load_config(run_id=rid, events=30)
    admin = BrokerAdmin(cfg.old)
    prefix = f"t10-{rid}-"
    admin.reset_prefix(prefix)
    ex = cfg.exchange_name
    qa = cfg.indep_queue("a")
    qw = cfg.group_queue("workers")
    qb = cfg.group_queue("backlog")
    allq = [qa, cfg.indep_queue("b"), qw, qb]

    declare_exchange(cfg.old, ex)
    for q in allq:
        declare_queue(cfg.old, q, ex)
    time.sleep(0.5)

    print("=== bindings of exchange AFTER declare ===")
    raw = admin._request("GET", f"/api/bindings/%2F")
    for b in raw:
        if b.get("source") == ex:
            print("BIND", json.dumps({k: b.get(k) for k in ("source","destination","destination_type","routing_key","vhost")}))

    print("=== queue details AFTER declare ===")
    for q in allq:
        d = admin.get_queue(q)
        print("Q", q, None if d is None else {k: d.get(k) for k in ("durable","auto_delete","state","messages_ready","consumers")})

    # Start consumers on the three live roles exactly like aligned Phase 1.
    led_a = DeliveryLedger("diag-a", cfg.run_dir)
    led_b = DeliveryLedger("diag-b", cfg.run_dir)
    led_w = DeliveryLedger("diag-w", cfg.run_dir)
    reps = [
        ConsumerReplica("a", "O1", cfg.old, qa, ex, led_a),
        ConsumerReplica("b", "O1", cfg.old, cfg.indep_queue("b"), ex, led_b),
        ConsumerReplica("w1", "O1", cfg.old, qw, ex, led_w),
        ConsumerReplica("w2", "O2", cfg.old, qw, ex, led_w),
    ]
    for r in reps:
        r.start()
    time.sleep(0.5)
    print("=== consumer counts ===", admin.consumer_queue_names())

    # Publish 30 events directly (single broker) with a fresh connection.
    conn = Connection(heartbeat=60, **cfg.old.amqp_kwargs())
    ch = conn.channel()
    prod = Producer(ch)
    for seq in range(1, 31):
        prod.publish({"seq": seq, "uid": f"{rid}-{seq:06d}"}, exchange=ex, routing_key="",
                     serializer="json", headers={"x-event-uid": f"{rid}-{seq:06d}", "x-event-seq": seq},
                     delivery_mode=2)
    conn.close()
    print("published 30")
    time.sleep(2.0)

    print("=== queue depths AFTER publish+2s ===")
    for q in allq:
        print("Q", q, "depth(ready,unacked,consumers)=", admin.queue_depth(q))

    print("=== bindings AFTER publish ===")
    raw = admin._request("GET", f"/api/bindings/%2F")
    for b in raw:
        if b.get("source") == ex:
            print("BIND", json.dumps({k: b.get(k) for k in ("source","destination","destination_type","routing_key")}))

    print("=== exchange stats ===")
    exd = admin._request("GET", f"/api/exchanges/%2F/{ex}")
    print(json.dumps({k: exd.get(k) for k in ("name","type","durable","message_stats")}, default=str)[:800])

    for r in reps:
        r.stop()
    print("DIAG_DONE rid=", rid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
