"""Role CLIs for running drill components as separate containers/processes.

Currently used by the aligned drill to spawn the independent producer process::

    python -m cutover_lab.roles producer --config cutover_lab/runs/<id>/producer-config.json

A standalone consumer role is provided for multi-peer (``lab.py --peers``)
deployments where each subscriber replica runs in its own container.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


def producer_role(argv: list[str] | None = None) -> int:
    from cutover_lab.producer import producer_main

    return producer_main(argv)


def consumer_role(argv: list[str] | None = None) -> int:
    from kombu import Connection, Consumer

    from cutover_lab.config import BrokerEndpoint
    from cutover_lab.ledger import DeliveryLedger
    from cutover_lab.topology import durable_queue

    parser = argparse.ArgumentParser(description="Standalone subscriber replica role")
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    endpoint = BrokerEndpoint(**config["broker"])
    ledger = DeliveryLedger(role=config["role"], run_dir=Path(config["run_dir"]))
    stop = threading.Event()

    def on_message(body: dict, message) -> None:
        headers = getattr(message, "headers", None) or {}
        uid = headers.get("x-event-uid") or body.get("uid")
        first = ledger.accept(uid, int(body["seq"]), endpoint.label, config.get("replica", "standalone"))
        if first and config.get("handler_sleep_ms"):
            time.sleep(config["handler_sleep_ms"] / 1000.0)
        message.ack()

    conn = Connection(heartbeat=60, **endpoint.amqp_kwargs())
    channel = conn.channel()
    consumer = Consumer(
        channel,
        queues=[durable_queue(config["queue"], config["exchange"])],
        callbacks=[on_message],
        prefetch_count=int(config.get("prefetch", 16)),
        auto_declare=True,
    )
    consumer.consume()
    print(json.dumps({"type": "ready", "role": config["role"], "broker": endpoint.label}), flush=True)
    try:
        while not stop.is_set():
            try:
                conn.drain_events(timeout=0.2)
            except TimeoutError:
                continue
    except KeyboardInterrupt:
        pass
    finally:
        try:
            consumer.cancel()
        except Exception:
            pass
        conn.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cutover_lab.roles")
    sub = parser.add_subparsers(dest="role", required=True)
    sub.add_parser("producer", help="dual-write producer (args after are passed through)")
    sub.add_parser("consumer", help="standalone consumer replica")
    args, remaining = parser.parse_known_args(argv)
    if args.role == "producer":
        return producer_role(remaining)
    if args.role == "consumer":
        return consumer_role(remaining)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
