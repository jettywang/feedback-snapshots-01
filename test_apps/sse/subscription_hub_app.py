"""Reference Litestar SSE service exercising the subscription recovery middleware.

Run with uvicorn (from the repository root):

    python -m uvicorn test_apps.sse.subscription_hub_app:app --host 127.0.0.1 --port 8765

Endpoints:

* ``GET /sse`` and ``GET /events`` -- SSE stream.  Resume with the standard
  ``Last-Event-ID: <seq>`` request header (or ``?last_event_id=<seq>``).
  Every frame carries ``id: <monotonic seq>``.
* ``GET /health`` -- liveness plus the serving PID (the scenario never
  restarts the process/listener).
* ``POST /admin/publish`` -- ``{"data": "...", "event": "optional"}`` numbers
  and fans out one event; returns ``{"seq": n, "active_subscriptions": m}``.
* ``GET/POST /admin/config`` -- inspect or atomically change the runtime
  backlog/write-timeout/retention settings (tighten and rollback in place).
* ``GET /admin/state`` -- full consistent snapshot: event sequence, active
  subscription count and per-connection cursor/write-wait state.
* ``GET /admin/subscriptions`` and ``GET /admin/metrics`` -- slices of it.
"""

from __future__ import annotations

import os
from typing import Any

from litestar import Litestar, get, post
from litestar.connection import Request
from litestar.exceptions import HTTPException
from litestar.response.sse_subscriptions import HubConfig, SubscriptionHub, SubscriptionSSE

__all__ = ("app", "create_subscription_app")


def create_subscription_app(
    hub: SubscriptionHub | None = None,
    config: HubConfig | None = None,
) -> Litestar:
    """Build the reference app, optionally sharing an injected hub."""
    subscription_hub = hub or SubscriptionHub(config)

    async def _sse(request: Request) -> SubscriptionSSE:
        header_id = request.headers.get("last-event-id")
        if header_id is None:
            header_id = request.query_params.get("last_event_id")
        last_event_id = _parse_header_id(header_id)
        client = request.client
        peer = f"{client.host}:{client.port}" if client is not None else "unknown"
        subscription = subscription_hub.register(peer=peer, last_event_id=last_event_id)
        return SubscriptionSSE(
            subscription,
            subscription_hub,
            ping_interval=subscription_hub.config.ping_interval,
        )

    sse_route = get("/sse")(_sse)
    events_route = get("/events")(_sse)

    @get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "pid": os.getpid(), "service": "sse-subscription-hub"}

    @get("/admin/state")
    async def admin_state() -> dict[str, Any]:
        return subscription_hub.snapshot()

    @get("/admin/subscriptions")
    async def admin_subscriptions() -> list[dict[str, Any]]:
        return [sub.snapshot(subscription_hub.log) for sub in subscription_hub.subscriptions]

    @get("/admin/metrics")
    async def admin_metrics() -> dict[str, Any]:
        snapshot = subscription_hub.snapshot()
        return {
            "pid": snapshot["pid"],
            "event_seq": snapshot["event_seq"],
            "oldest_seq": snapshot["oldest_seq"],
            "log_events": snapshot["log_events"],
            "log_bytes": snapshot["log_bytes"],
            "active_subscriptions": snapshot["active_subscriptions"],
            "registered_total": snapshot["registered_total"],
            "released_total": snapshot["released_total"],
            "config": snapshot["config"],
        }

    @get("/admin/config")
    async def admin_get_config() -> dict[str, Any]:
        return {"config": subscription_hub.config.as_dict()}

    @post("/admin/config")
    async def admin_set_config(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception as exc:  # pragma: no cover - defensive
            raise HTTPException(status_code=400, detail="invalid JSON body") from exc
        if not isinstance(body, dict) or not body:
            raise HTTPException(status_code=400, detail="expected a non-empty JSON object of config values")
        try:
            config = subscription_hub.configure(**body)
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"config": config.as_dict()}

    @post("/admin/publish")
    async def admin_publish(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid JSON body") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="expected a JSON object")
        data = body.get("data", "")
        event = body.get("event")
        retry = body.get("retry")
        if event is not None and not isinstance(event, str):
            raise HTTPException(status_code=400, detail="event must be a string or null")
        if retry is not None and not isinstance(retry, int):
            raise HTTPException(status_code=400, detail="retry must be an integer or null")
        sse_event = subscription_hub.publish(data, event=event, retry=retry)
        return {
            "seq": sse_event.seq,
            "active_subscriptions": subscription_hub.active_count,
        }

    @post("/admin/publish-batch")
    async def admin_publish_batch(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid JSON body") from exc
        if not isinstance(body, dict) or not isinstance(body.get("events"), list) or not body["events"]:
            raise HTTPException(status_code=400, detail="expected {'events': [{'data': ...}, ...]}")
        first_seq: int | None = None
        last_seq = 0
        for item in body["events"]:
            if not isinstance(item, dict):
                raise HTTPException(status_code=400, detail="each event must be an object")
            sse_event = subscription_hub.publish(
                item.get("data", ""),
                event=item.get("event"),
                retry=item.get("retry"),
            )
            if first_seq is None:
                first_seq = sse_event.seq
            last_seq = sse_event.seq
        return {
            "first_seq": first_seq,
            "last_seq": last_seq,
            "count": len(body["events"]),
            "active_subscriptions": subscription_hub.active_count,
        }

    return Litestar(
        request_max_body_size=None,
        route_handlers=[
            sse_route,
            events_route,
            health,
            admin_state,
            admin_subscriptions,
            admin_metrics,
            admin_get_config,
            admin_set_config,
            admin_publish,
            admin_publish_batch,
        ],
    )


def _parse_header_id(value: str | None) -> int | None:
    from litestar.response.sse_subscriptions import parse_last_event_id

    return parse_last_event_id(value)


app = create_subscription_app()
