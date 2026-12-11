"""Falcon ASGI site for the R074 media-fallback scenario.

The same path ``/reports/{report_id}`` serves:

* a structured JSON summary when the client asks for the summary shape
  (``?mode=summary`` or an ``Accept`` of ``application/json``);
* a continuous byte download when the client asks for the download shape
  (``?mode=download``, or an ``Accept`` naming one of the r074 download
  media types / ``application/octet-stream``).

The download generation is selected by the process-wide :class:`CandidateGate`
(or an explicit generation in ``Accept``).  The response content type is taken
from the resolved :class:`Plan`, i.e. from the same candidate that produces the
stream bytes.  The ``/__r074/control`` routes are the on-site switch panel
used by black-box probes and the standalone runner.
"""

from __future__ import annotations

import argparse
from typing import Any

import falcon
import falcon.asgi

try:  # Support both package import and direct sys.path insertion.
    from .r074_pipeline import DownloadStream
    from .r074_pipeline import SiteState
except ImportError:  # pragma: no cover - flat script usage
    from r074_pipeline import DownloadStream
    from r074_pipeline import SiteState

CONTROL_KEYS = (
    'chunk_count',
    'chunk_size',
    'chunk_delay',
    'queue_max',
    'fail_setup',
    'fail_after_chunks',
)


def choose_response_shape(req: falcon.asgi.Request) -> str:
    """Decide the response shape from the client's legitimate request."""

    mode = req.params.get('mode')
    if mode == 'summary':
        return 'summary'
    if mode in ('download', 'stream'):
        return 'download'

    accept = req.accept or ''
    if (
        'application/vnd.feedback.r074' in accept
        or 'application/octet-stream' in accept
    ):
        return 'download'
    return 'summary'


class HealthResource:
    """Cheap health probe used for the P99 budget."""

    def __init__(self, state: SiteState):
        self._state = state

    async def on_get(self, req: falcon.asgi.Request, resp: falcon.asgi.Response):
        resp.media = {'status': 'ok', 'gate_mode': self._state.gate.mode}


class ReportResource:
    """Overloaded path: structured summary or continuous download."""

    def __init__(self, state: SiteState):
        self._state = state

    async def on_get(
        self,
        req: falcon.asgi.Request,
        resp: falcon.asgi.Response,
        report_id: str,
    ) -> None:
        if choose_response_shape(req) == 'summary':
            snapshot = self._state.snapshot()
            resp.media = {
                'report_id': report_id,
                'kind': 'structured_summary',
                'status': 'ok',
                'gate_mode': snapshot['gate_mode'],
                'active_conversions': snapshot['active_count'],
                'active_task_ids': [task['id'] for task in snapshot['active_tasks']],
                'last_settled_generation': self._state.shared[
                    'last_settled_generation'
                ],
                'gate_counters': snapshot['gate_counters'],
            }
            return

        plan = await self._state.gate.prepare_plan(report_id, req.accept)
        # Falcon owns the raw ASGI receive callable on the request; the stream
        # uses it to observe http.disconnect and cancel its conversion task.
        receive = getattr(req, '_receive', None)
        stream = DownloadStream(plan, self._state, receive=receive)
        resp.content_type = plan.media_type
        resp.stream = stream
        # Expose the owned task id for in-process probes that prefer not to
        # poll the registry.
        resp.context['r074_task_id'] = stream.task_id
        resp.context['r074_plan_id'] = plan.plan_id


class StateResource:
    """Read-only observability snapshot for black-box clients."""

    def __init__(self, state: SiteState):
        self._state = state

    async def on_get(self, req: falcon.asgi.Request, resp: falcon.asgi.Response):
        resp.media = self._state.snapshot()


class ControlResource:
    """In-process operator switch / fault injection panel."""

    def __init__(self, state: SiteState):
        self._state = state

    async def on_get(self, req: falcon.asgi.Request, resp: falcon.asgi.Response):
        resp.media = self._state.snapshot()

    async def on_post(
        self,
        req: falcon.asgi.Request,
        resp: falcon.asgi.Response,
    ) -> None:
        payload: dict[str, Any] = await req.get_media()
        action = payload.get('action')

        if action == 'switch':
            self._state.gate.switch(str(payload.get('mode', 'legacy')))
        elif action == 'configure':
            kwargs = {key: payload[key] for key in CONTROL_KEYS if key in payload}
            self._state.gate.configure(**kwargs)
        elif action == 'reset':
            self._state.reset()
        elif action == 'snapshot':
            pass
        else:
            resp.status = falcon.HTTP_400
            resp.media = {'error': 'unknown action', 'action': action}
            return

        resp.media = self._state.snapshot()


def build_app(state: SiteState | None = None, control: bool = True) -> falcon.asgi.App:
    """Build the R074 Falcon ASGI application bound to ``state``."""

    app = falcon.asgi.App()
    site_state = state or SiteState()
    app.add_route('/health', HealthResource(site_state))
    app.add_route('/reports/{report_id}', ReportResource(site_state))
    if control:
        app.add_route('/__r074/state', StateResource(site_state))
        app.add_route('/__r074/control', ControlResource(site_state))
    return app


def serve(
    host: str = '127.0.0.1',
    port: int = 8741,
    state: SiteState | None = None,
) -> None:
    """Run the site with uvicorn (used by ``python -m ...r074_site``)."""

    import uvicorn

    uvicorn.run(
        build_app(state or SiteState()),
        host=host,
        port=port,
        log_level='warning',
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description='R074 Falcon media-fallback site')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8741)
    args = parser.parse_args(argv)
    serve(host=args.host, port=args.port)


if __name__ == '__main__':
    main()
