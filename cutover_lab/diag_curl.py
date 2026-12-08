"""Ground-truth probe: compare patched urllib admin client against curl."""
from __future__ import annotations

import json
import os
import subprocess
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
from cutover_lab.topology import declare_exchange, declare_queue


def curl_json(url: str, user: str, password: str) -> dict:
    result = subprocess.run(
        ["curl", "-s", "--max-time", "6", "-u", f"{user}:{password}", url],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        return {"_curl_error": result.stderr.strip()}
    return json.loads(result.stdout)


def main() -> int:
    rid = "curl" + uuid.uuid4().hex[:6]
    cfg = load_config(run_id=rid, events=10)
    print("proxy env:", {k: v for k, v in os.environ.items() if "proxy" in k.lower()} or "(none)")
    ex = cfg.exchange_name
    queue = cfg.indep_queue("backlog")
    admin = BrokerAdmin(cfg.old)

    declare_exchange(cfg.old, ex)
    declare_queue(cfg.old, queue, ex)
    conn = Connection(heartbeat=60, **cfg.old.amqp_kwargs())
    channel = conn.channel()
    producer = Producer(channel)
    for seq in range(1, 11):
        producer.publish(
            {"seq": seq, "uid": f"{rid}-{seq:06d}"}, exchange=ex, routing_key="",
            serializer="json", headers={"x-event-uid": f"{rid}-{seq:06d}", "x-event-seq": seq},
            delivery_mode=2,
        )
    conn.close()
    time.sleep(1.5)

    urllib_queue = admin.get_queue(queue) or {}
    print("URLLIB keys:", sorted(urllib_queue.keys()))
    print("URLLIB depth:", admin.queue_depth(queue))

    url = f"http://{cfg.old.host}:{cfg.old.mgmt_port}/api/queues/%2F/{queue}"
    curl_queue = curl_json(url, cfg.old.user, cfg.old.password)
    print("CURL keys:", sorted(curl_queue.keys()) if isinstance(curl_queue, dict) else curl_queue)
    print("CURL depth:", curl_queue.get("messages_ready"),
          curl_queue.get("messages_unacknowledged"), curl_queue.get("consumers"))

    consumers = curl_json(f"http://{cfg.old.host}:{cfg.old.mgmt_port}/api/consumers",
                          cfg.old.user, cfg.old.password)
    print("CURL /api/consumers count:", len(consumers) if isinstance(consumers, list) else consumers)

    admin.delete_queue(queue)
    admin.delete_exchange(ex)
    print("CURLCMP_DONE", rid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
