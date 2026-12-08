"""Dump the actual RabbitMQ management API JSON shapes for correct parsing."""
from __future__ import annotations

import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kombu import Connection, Producer

from cutover_lab.config import load_config
from cutover_lab.ledger import DeliveryLedger
from cutover_lab.runtime import ConsumerReplica
from cutover_lab.topology import declare_exchange, declare_queue


def curl_json(url: str, user: str, password: str):
    result = subprocess.run(
        ["curl", "-s", "--max-time", "8", "-u", f"{user}:{password}", url],
        capture_output=True, text=True,
    )
    return json.loads(result.stdout)


def main() -> int:
    rid = "api" + uuid.uuid4().hex[:6]
    cfg = load_config(run_id=rid, events=5)
    out_dir = cfg.run_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    base = cfg.old.mgmt_base
    auth = (cfg.old.user, cfg.old.password)
    ex = cfg.exchange_name
    queue = cfg.indep_queue("q")

    declare_exchange(cfg.old, ex)
    declare_queue(cfg.old, queue, ex)

    conn = Connection(heartbeat=60, **cfg.old.amqp_kwargs())
    ch = conn.channel()
    prod = Producer(ch)
    for seq in range(1, 6):
        prod.publish({"seq": seq}, exchange=ex, serializer="json",
                     headers={"x-event-uid": f"{rid}-{seq:06d}"}, delivery_mode=2)
    conn.close()

    ledger = DeliveryLedger("apiprobe", out_dir)
    replica = ConsumerReplica("apiprobe", "O1", cfg.old, queue, ex, ledger)
    replica.start()
    time.sleep(1.5)

    dump = {}
    dump["queue_list"] = curl_json(f"{base}/api/queues/%2F", *auth)
    dump["queue_detail"] = curl_json(f"{base}/api/queues/%2F/{queue}", *auth)
    dump["consumers"] = curl_json(f"{base}/api/consumers", *auth)
    dump["bindings"] = curl_json(f"{base}/api/bindings/%2F", *auth)
    (out_dir / "api_dump.json").write_text(json.dumps(dump, indent=2, ensure_ascii=False), encoding="utf-8")

    print("RID", rid)
    qd = dump["queue_detail"]
    print("DETAIL keys:", sorted(qd.keys()))
    for key in ("messages", "messages_ready", "messages_unacknowledged", "consumers",
                "incoming", "deliveries", "consumer_details"):
        value = qd.get(key, "<ABSENT>")
        text = json.dumps(value, ensure_ascii=False)
        print(f"DETAIL {key} = {text[:400]}")
    ql = [q for q in dump["queue_list"] if q.get("name") == queue]
    if ql:
        q = ql[0]
        print("LIST keys:", sorted(q.keys()))
        for key in ("messages", "messages_ready", "messages_unacknowledged", "consumers"):
            print(f"LIST {key} = {q.get(key, '<ABSENT>')}")
    print("CONSUMERS raw:", json.dumps(dump["consumers"], ensure_ascii=False)[:800])
    replica.stop()
    print("APIDUMP_DONE", out_dir / "api_dump.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
