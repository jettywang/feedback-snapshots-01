import socket
from functools import partial
from logging import getLogger

import eventlet
import six
from eventlet.event import Event
from werkzeug.routing import Rule
from werkzeug.wrappers import Response

from nameko.constants import HTTP_WORKER_POOL_KEY
from nameko.exceptions import (
    BadRequest, ClientDisconnected, WorkerQueueFull, serialize
)
from nameko.extensions import Entrypoint
from nameko.web.server import WebServer


_log = getLogger(__name__)

#: kill reason recorded for workers whose client disconnected mid-request
CLIENT_DISCONNECTED = 'client_disconnected'


class HttpRequestHandler(Entrypoint):
    server = WebServer()

    worker_pool_key = HTTP_WORKER_POOL_KEY

    def __init__(self, method, url, **kwargs):
        self.method = method
        self.url = url
        super(HttpRequestHandler, self).__init__(**kwargs)

    def get_url_rule(self):
        return Rule(self.url, methods=self.method.split(','))

    def setup(self):
        self.server.register_provider(self)

    def stop(self):
        self.server.unregister_provider(self)
        super(HttpRequestHandler, self).stop()

    def get_entrypoint_parameters(self, request):
        args = (request,)
        kwargs = request.path_values
        return args, kwargs

    def handle_request(self, request):
        request.shallow = False
        watcher = None
        try:
            context_data = self.server.context_data_from_headers(request)
            args, kwargs = self.get_entrypoint_parameters(request)

            self.check_signature(args, kwargs)
            event = Event()
            state = {'worker_ctx': None}
            sock = self.server.get_client_socket()
            if sock is not None and hasattr(socket, 'MSG_PEEK'):
                watcher = eventlet.spawn(
                    self.watch_for_disconnect, sock, event, state)

            worker_ctx = self.container.spawn_worker(
                self, args, kwargs, context_data=context_data,
                handle_result=partial(self.handle_result, event))
            state['worker_ctx'] = worker_ctx
            if event.ready():
                # the client disconnected while the worker was queued
                self.container.kill_worker(
                    worker_ctx, reason=CLIENT_DISCONNECTED)

            result = event.wait()

            response = self.response_from_result(result)

        except ClientDisconnected:
            response = self.response_from_disconnect()
        except WorkerQueueFull:
            response = self.response_from_queue_full()
        except Exception as exc:
            response = self.response_from_exception(exc)
        finally:
            if watcher is not None:
                watcher.kill()
        return response

    def watch_for_disconnect(self, sock, event, state):
        """ Watch the client socket while a request is in flight. If the
        client goes away, kill its worker so the slot and the active count
        are released promptly, and unblock ``handle_request``.
        """
        try:
            while not event.ready():
                try:
                    data = sock.recv(1, socket.MSG_PEEK)
                except socket.timeout:
                    continue
                if data:
                    # pipelined data; the client is still there and we must
                    # not consume its bytes, so stop watching
                    return
                if event.ready():
                    return
                worker_ctx = state.get('worker_ctx')
                if worker_ctx is not None:
                    self.container.kill_worker(
                        worker_ctx, reason=CLIENT_DISCONNECTED)
                self._send_disconnect(event)
                return
        except Exception:
            # connection reset or otherwise broken: the client is gone
            if not event.ready():
                worker_ctx = state.get('worker_ctx')
                if worker_ctx is not None:
                    self.container.kill_worker(
                        worker_ctx, reason=CLIENT_DISCONNECTED)
                self._send_disconnect(event)

    @staticmethod
    def _send_disconnect(event):
        try:
            event.send_exception(ClientDisconnected())
        except AssertionError:
            pass  # the worker's result arrived concurrently

    def handle_result(self, event, worker_ctx, result, exc_info):
        event.send(result, exc_info)
        return result, exc_info

    def response_from_disconnect(self):
        return Response(
            u'Client Closed Request\n',
            status=499,
        )

    def response_from_queue_full(self):
        return Response(
            u'Too many queued requests\n',
            status=503,
        )

    def response_from_result(self, result):
        if isinstance(result, Response):
            return result

        headers = None
        if isinstance(result, tuple):
            if len(result) == 3:
                status, headers, payload = result
            else:
                status, payload = result
        else:
            payload = result
            status = 200

        if not isinstance(payload, six.string_types):
            raise TypeError(
                "Payload must be a string. Got `{!r}`".format(payload)
            )

        return Response(
            payload,
            status=status,
            headers=headers,
        )

    def response_from_exception(self, exc):
        if (
            isinstance(exc, self.expected_exceptions) or
            isinstance(exc, BadRequest)
        ):
            status_code = 400
        else:
            status_code = 500
        error_dict = serialize(exc)
        payload = u'Error: {exc_type}: {value}\n'.format(**error_dict)

        return Response(
            payload,
            status=status_code,
        )


http = HttpRequestHandler.decorator
