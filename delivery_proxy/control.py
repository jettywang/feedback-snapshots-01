"""JSON control plane: throttling, work orders and live metrics."""

from __future__ import annotations

import json

from tornado import web


class _JsonHandler(web.RequestHandler):
    def _body(self) -> dict:
        if not self.request.body:
            return {}
        return json.loads(self.request.body.decode("utf-8"))

    def write_json(self, payload: dict, status: int = 200) -> None:
        self.set_status(status)
        self.set_header("Content-Type", "application/json")
        self.finish(json.dumps(payload, indent=2, sort_keys=True))


class ControlHandler(_JsonHandler):
    def get(self) -> None:
        limiters = self.settings["limiters"]
        configs = {
            route: {
                "rate_bps": config.rate_bps,
                "burst_bytes": config.burst_bytes,
            }
            for route, config in limiters.configs().items()
        }
        self.write_json({"routes": configs})

    def post(self) -> None:
        payload = self._body()
        route = payload.get("route")
        if not route:
            self.write_json({"error": "route is required"}, status=400)
            return
        rate_bps = payload.get("rate_bps")
        burst_bytes = payload.get("burst_bytes")
        note = payload.get("note", "")
        limiters = self.settings["limiters"]
        work_orders = self.settings["work_orders"]
        config = limiters.set_rate(route, rate_bps, burst_bytes)

        recorded = []
        work_order_id = payload.get("work_order_id")
        if work_order_id:
            try:
                order = work_orders.get(work_order_id)
            except KeyError:
                self.write_json({"error": "unknown work_order_id"}, status=404)
                return
            order.record(config.rate_bps, config.burst_bytes, note)
            recorded.append(order.work_order_id)
        else:
            for order in work_orders.open_orders_for(route):
                order.record(config.rate_bps, config.burst_bytes, note)
                recorded.append(order.work_order_id)

        self.write_json(
            {
                "route": route,
                "rate_bps": config.rate_bps,
                "burst_bytes": config.burst_bytes,
                "recorded_work_orders": recorded,
            }
        )


class MetricsHandler(_JsonHandler):
    def get(self) -> None:
        streams = self.settings["streams"]
        route = self.get_argument("route", default=None)
        self.write_json(
            {
                "live": streams.snapshots(route),
                "finished": streams.finished_summaries(route),
            }
        )


class WorkOrderHandler(_JsonHandler):
    def get(self, suffix: str = "") -> None:
        work_orders = self.settings["work_orders"]
        suffix = (suffix or "").strip("/")
        if not suffix:
            self.write_json({"work_orders": [order.summary() for order in work_orders.list()]})
            return
        parts = suffix.split("/")
        try:
            order = work_orders.get(parts[0])
        except KeyError:
            self.write_json({"error": "unknown work_order_id"}, status=404)
            return
        self.write_json(order.summary())

    def post(self, suffix: str = "") -> None:
        work_orders = self.settings["work_orders"]
        suffix = (suffix or "").strip("/")
        if not suffix:
            payload = self._body()
            route = payload.get("route")
            if not route:
                self.write_json({"error": "route is required"}, status=400)
                return
            order = work_orders.open(route, payload.get("reason", ""))
            self.write_json(order.summary(), status=201)
            return
        parts = suffix.split("/")
        if len(parts) == 2 and parts[1] == "close":
            try:
                order = work_orders.close(parts[0])
            except KeyError:
                self.write_json({"error": "unknown work_order_id"}, status=404)
                return
            self.write_json(order.summary())
            return
        self.write_json({"error": "not found"}, status=404)
