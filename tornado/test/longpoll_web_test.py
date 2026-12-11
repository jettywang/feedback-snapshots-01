# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

"""End-to-end tests for an event-driven long-polling handler built on
`tornado.longpoll.ResultBus`.
"""

import asyncio
import json

from tornado import longpoll, web
from tornado.concurrent import Future
from tornado.testing import AsyncHTTPTestCase


class LongPollApplicationTest(AsyncHTTPTestCase):
    def get_app(self):
        self.bus = longpoll.ResultBus(max_size=50)

        class PublishHandler(web.RequestHandler):
            def initialize(self):
                self.bus = self.application.bus

            def post(self):
                cursor = self.bus.publish(self.get_argument("payload"))
                self.write(json.dumps({"cursor": cursor}))

        class UpdatesHandler(web.RequestHandler):
            def initialize(self):
                self.bus = self.application.bus

            async def post(self):
                try:
                    cursor = int(self.get_argument("cursor", "0"))
                except ValueError:
                    cursor = 0
                self.wait_future = self.bus.poll(cursor)
                try:
                    cursor, results = await self.wait_future
                except asyncio.CancelledError:
                    # Client went away; do not write to a closed stream.
                    return
                if self.request.connection.stream.closed():
                    return
                self.write(json.dumps({"cursor": cursor, "results": results}))

            def on_connection_close(self):
                wait_future = getattr(self, "wait_future", None)
                if wait_future is not None:
                    wait_future.cancel()

        app = web.Application(
            [("/publish", PublishHandler), ("/updates", UpdatesHandler)]
        )
        app.bus = self.bus
        return app

    def publish(self, payload):
        response = self.fetch("/publish", method="POST", body=f"payload={payload}")
        self.assertEqual(200, response.code)
        return json.loads(response.body)["cursor"]

    def start_updates(self, cursor=0, **kwargs):
        future = self.http_client.fetch(
            self.get_url("/updates"),
            method="POST",
            body=f"cursor={cursor}",
            **kwargs,
        )
        future.add_done_callback(self.stop)
        return future

    def test_immediate_result_does_not_block(self):
        cursor = self.publish("hello")
        self.start_updates(0)
        future = self.wait(timeout=5)
        response = future.result()
        body = json.loads(response.body)
        self.assertEqual(["hello"], body["results"])
        self.assertEqual(cursor, body["cursor"])
        self.assertEqual(0, len(self.bus._waiters))

    def test_waits_then_returns_on_publish(self):
        self.start_updates(0)

        def publish_then_stop():
            self.assertEqual(1, len(self.bus._waiters))
            self.bus.publish("wake")

        self.io_loop.call_later(0.15, publish_then_stop)
        future = self.wait(timeout=5)
        body = json.loads(future.result().body)
        self.assertEqual(["wake"], body["results"])
        self.assertEqual(0, len(self.bus._waiters))

    def test_each_client_gets_its_own_results(self):
        # Both clients have already rendered "a" and park at the same
        # cursor; they must be tracked as distinct waiters.
        first = self.publish("a")

        future_a = self.http_client.fetch(
            self.get_url("/updates"),
            method="POST",
            body=f"cursor={first}",
        )
        future_b = self.http_client.fetch(
            self.get_url("/updates"),
            method="POST",
            body=f"cursor={first}",
        )

        def publish_then_stop():
            self.bus.publish("b")
            third = self.bus.publish("c")
            self.stop(third)

        self.io_loop.call_later(0.1, publish_then_stop)
        third = self.wait(timeout=5)

        # Block until both HTTP responses have actually completed.
        done = Future()
        pending = {future_a, future_b}

        def collect(future):
            pending.discard(future)
            if not pending:
                done.set_result(None)

        future_a.add_done_callback(collect)
        future_b.add_done_callback(collect)
        if not done.done():
            done.add_done_callback(lambda _: self.stop())
            self.wait(timeout=5)

        body_a = json.loads(future_a.result().body)
        body_b = json.loads(future_b.result().body)

        # Both parked after "a", so both independently receive b and c.
        self.assertEqual(["b", "c"], body_a["results"])
        self.assertEqual(third, body_a["cursor"])
        self.assertEqual(["b", "c"], body_b["results"])
        self.assertEqual(third, body_b["cursor"])

    def test_caught_up_client_receives_only_new_messages(self):
        # A client whose cursor is behind drains the buffer immediately;
        # a caught-up client parks and gets only messages published later.
        self.publish("a")
        self.publish("b")

        # Behind client returns immediately with the whole backlog.
        behind = self.fetch("/updates", method="POST", body="cursor=0")
        self.assertEqual(
            ["a", "b"], json.loads(behind.body)["results"]
        )

        # Caught-up client parks until the next publish.
        caught_up = self.start_updates(cursor=2)
        self.io_loop.call_later(0.1, lambda: self.bus.publish("c"))
        response = self.wait(timeout=5).result()
        self.assertEqual(["c"], json.loads(response.body)["results"])

    def test_disconnected_client_leaves_no_waiter(self):
        future = self.start_updates(0, request_timeout=0.2)
        # The client-side request timeout fires and closes the connection;
        # its done-callback stops the loop with the (failed) future.
        timed_out = self.wait(timeout=5)
        self.assertIs(timed_out, future)
        self.assertIsNotNone(future.exception())

        # Cancellation reaches the bus waiter across a couple of scheduled
        # callbacks; poll until the detachment actually completes.
        def check_drained(attempt):
            if not self.bus._waiters:
                # A late publish must not resurrect the abandoned request.
                self.bus.publish("after close")
                self.io_loop.call_later(0.1, self.stop)
            elif attempt < 50:
                self.io_loop.call_later(0.02, check_drained, attempt + 1)
            else:
                self.fail("waiter was not removed after disconnect")

        self.io_loop.call_later(0.0, check_drained, 0)
        self.wait(timeout=5)
        self.assertTrue(future.done())
        self.assertEqual(0, len(self.bus._waiters))

    def test_parked_request_wakes_and_drains(self):
        # The bus-level no-timer guarantee is covered in longpoll_test.py
        # without HTTP machinery; here we assert the request truly parks
        # (no busy polling) and is delivered by a single later publish.
        self.start_updates(0)

        def inspect_then_publish():
            self.assertEqual(1, len(self.bus._waiters))
            self.bus.publish("go")

        self.io_loop.call_later(0.1, inspect_then_publish)
        future = self.wait(timeout=5)
        response = future.result()
        self.assertEqual(200, response.code)
        self.assertEqual(["go"], json.loads(response.body)["results"])
        self.assertEqual(0, len(self.bus._waiters))
