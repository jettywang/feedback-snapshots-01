"""Fan-out write service with per-destination backpressure.

Run two netcat-like peers and watch one of them stall without slowing
the other::

    # terminal 1 (healthy peer)
    nc -l 127.0.0.1 9001
    # terminal 2 (stop reading to simulate a slow downstream)
    nc -l 127.0.0.1 9002

    python writeservice_demo.py

The service keeps one writer greenlet and one bounded queue per
destination, so a target that stops reading only applies backpressure to
traffic addressed to it; the healthy target keeps draining at full speed.
"""
from __future__ import print_function

import gevent
from gevent.writeservice import WriteService


def main():
    service = WriteService(max_buffer_bytes=8 * 1024 * 1024)
    service.add_destination('healthy', ('127.0.0.1', 9001))
    service.add_destination('slow', ('127.0.0.1', 9002))

    counter = 0
    while True:
        message = b'message %d\n' % counter
        # send() blocks only if that specific destination's 8 MiB
        # buffer is full; healthy destinations are never held up.
        service.send('healthy', message)
        service.send('slow', message)
        counter += 1
        gevent.sleep(0.01)


if __name__ == '__main__':
    main()
