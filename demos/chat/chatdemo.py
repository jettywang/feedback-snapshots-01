#!/usr/bin/env python3
#
# Copyright 2009 Facebook
#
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

import asyncio
import tornado
import os.path
import uuid

from tornado.options import define, options, parse_command_line

define("port", default=8888, help="run on the given port", type=int)
define("debug", default=True, help="run in debug mode")


def is_local_url(url):
    r"""Returns True if ``url`` is a path on this site (not a different host).

    Browsers ignore tabs and newlines and treat backslashes like slashes, so
    "/\evil.com" and "/\t/evil.com" both mean "//evil.com", which is another
    host. Redirecting to a URL that fails this check could be an open redirect
    vulnerability (https://cwe.mitre.org/data/definitions/601.html).
    """
    url = url.strip("".join(chr(i) for i in range(0x21)))
    url = url.replace("\t", "").replace("\n", "").replace("\r", "")
    url = url.replace("\\", "/")
    return url.startswith("/") and not url.startswith("//")


class MessageBuffer:
    def __init__(self):
        # Event-driven bus: a parked long-poll request is woken exactly
        # once, the moment a message it has not seen is published. There
        # is no periodic wake-up timer, so an idle chat costs no CPU.
        self.bus = tornado.longpoll.ResultBus(max_size=200)

    def add_message(self, message):
        return self.bus.publish(message)


# Making this a non-singleton is left as an exercise for the reader.
global_message_buffer = MessageBuffer()


class MainHandler(tornado.web.RequestHandler):
    def get(self):
        _, messages = global_message_buffer.bus.take(0)
        self.render("index.html", messages=messages)


class MessageNewHandler(tornado.web.RequestHandler):
    """Post a new message to the chat room."""

    def post(self):
        message = {"id": str(uuid.uuid4()), "body": self.get_argument("body")}
        # render_string() returns a byte string, which is not supported
        # in json, so we must convert it to a character string.
        message["html"] = tornado.escape.to_unicode(
            self.render_string("message.html", message=message)
        )
        if next := self.get_argument("next", None):
            if not is_local_url(next):
                raise tornado.web.HTTPError(400)
            self.redirect(next)
        else:
            self.write(message)
        global_message_buffer.add_message(message)


class MessageUpdatesHandler(tornado.web.RequestHandler):
    """Long-polling request for new messages.

    Waits until new messages are available before returning anything.
    """

    async def post(self):
        # The cursor is the sequence number of the last message the
        # client rendered; 0 means it has seen nothing yet.
        try:
            cursor = int(self.get_argument("cursor", "0"))
        except ValueError:
            cursor = 0
        # Resolves immediately if messages are buffered, otherwise parks
        # the request until a newer one is published. The bus wakes this
        # request exactly once.
        self.wait_future = global_message_buffer.bus.poll(cursor)
        try:
            cursor, messages = await self.wait_future
        except asyncio.CancelledError:
            return
        if self.request.connection.stream.closed():
            return
        self.write(dict(messages=messages, cursor=cursor))

    def on_connection_close(self):
        wait_future = getattr(self, "wait_future", None)
        if wait_future is not None:
            wait_future.cancel()


async def main():
    parse_command_line()
    app = tornado.web.Application(
        [
            (r"/", MainHandler),
            (r"/a/message/new", MessageNewHandler),
            (r"/a/message/updates", MessageUpdatesHandler),
        ],
        cookie_secret="__TODO:_GENERATE_YOUR_OWN_RANDOM_VALUE_HERE__",
        template_path=os.path.join(os.path.dirname(__file__), "templates"),
        static_path=os.path.join(os.path.dirname(__file__), "static"),
        debug=options.debug,
    )
    app.listen(options.port)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
