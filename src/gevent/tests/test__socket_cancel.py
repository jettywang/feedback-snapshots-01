"""
Regression tests for cancelling a socket wait while the socket is becoming
ready.

A request can end client-side (or a greenlet can otherwise decide to stop
waiting) at the same moment the socket becomes readable. The cancellation is
delivered from a deferred loop callback. If that callback simply threw the
error into whichever waiter the socket watcher had when the callback ran, a
greenlet that had already resumed on the readiness and started its *next* wait
on the same socket would receive the stale error: its live request was
terminated a second time and the data that had just arrived was dropped.

These tests use ``socketpair`` so they don't need a TCP listener.
"""
import gevent
from gevent import socket
import gevent.testing as greentest


class CancelAndReadinessRacingTest(greentest.TestCase):

    def _make_pair(self):
        raw = socket.socketpair()
        left = socket.socket(fileno=raw[0].detach())
        right = socket.socket(fileno=raw[1].detach())
        self._close_on_teardown(left)
        self._close_on_teardown(right)
        return left, right

    def test_stale_cancel_does_not_kill_next_wait(self):
        # The greenlet reads twice from the same socket. The first wait is
        # resumed by readiness while a cancellation for it is already queued;
        # the second wait must survive and receive its data.
        left, right = self._make_pair()
        results = []

        def reader():
            for index in range(2):
                try:
                    results.append(left.recv(100))
                except BaseException as ex: # pylint:disable=broad-except
                    results.append(type(ex).__name__)
                    return

        greenlet = gevent.spawn(reader)
        gevent.sleep(0) # park in the first recv, registering its waiter

        hub = gevent.get_hub()
        # Arrange for the readiness callback to be processed before the
        # deferred cancellation: a zero timer runs first and feeds the io
        # watcher, then queues the cancellation. The loop then invokes the
        # pending io event (resuming the first recv) and only afterwards runs
        # the queued cancellation.
        right.sendall(b'A') # data for the first read
        watcher = left._read_event

        def trigger():
            watcher.feed(1, watcher.callback, *watcher.args)
            hub.cancel_wait(watcher, OSError(104, 'Connection reset by peer'))

        timer = hub.loop.timer(0)
        timer.start(trigger)
        self._close_on_teardown(timer)

        gevent.sleep(0.02) # let the loop process the feed, re-arm, and cancel
        right.sendall(b'B') # data for the second wait, if it survived
        greenlet.join(timeout=1)

        self.assertTrue(greenlet.ready(), greenlet)
        self.assertEqual(results, [b'A', b'B'], results)

    def test_close_and_readiness_terminates_once(self):
        # Closing a socket whose read is parked must terminate that read
        # exactly once, even if the socket also became readable.
        left, right = self._make_pair()
        results = []

        def reader():
            terminations = 0
            try:
                left.recv(100)
            except BaseException as ex: # pylint:disable=broad-except
                results.append(type(ex).__name__)
                terminations += 1
            finally:
                results.append(('dead', terminations))

        greenlet = gevent.spawn(reader)
        gevent.sleep(0) # parked

        left.close()
        right.sendall(b'X') # readiness simultaneous with the close
        greenlet.join(timeout=1)

        self.assertTrue(greenlet.ready(), greenlet)
        self.assertEqual(results[0], 'cancel_wait_ex', results)
        self.assertEqual(results[1], ('dead', 1), results)

    def test_stale_cancel_does_not_kill_next_send(self):
        # The write-watcher analogue of the read test: a cancelled send that
        # already resumed on writability must not kill the next send() the
        # same greenlet issues on the same socket.
        left, right = self._make_pair()
        left.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        results = []

        def writer():
            for index in range(2):
                try:
                    left.sendall(b'z' * 4096)
                    results.append('send%d' % index)
                except BaseException as ex: # pylint:disable=broad-except
                    results.append('send%d-%s' % (index, type(ex).__name__))
                    return

        greenlet = gevent.spawn(writer)
        gevent.sleep(0) # park in the first send, registering its waiter

        hub = gevent.get_hub()
        watcher = left._write_event

        def trigger():
            # Queue writability first, then the stale cancellation. The loop
            # invokes the write event (resuming send 0, which re-arms the
            # write watcher and parks on send 1) before the cancellation runs.
            watcher.feed(2, watcher.callback, *watcher.args)
            hub.cancel_wait(watcher, OSError(104, 'Connection reset by peer'))

        timer = hub.loop.timer(0)
        timer.start(trigger)
        self._close_on_teardown(timer)

        gevent.sleep(0.01)
        # Drain so the second send can complete.
        right.setblocking(False)
        try:
            for _ in range(20):
                if not right.recv(65536):
                    break
        except OSError:
            pass
        greenlet.join(timeout=1)

        self.assertTrue(greenlet.ready(), greenlet)
        self.assertEqual(results, ['send0', 'send1'], results)


if __name__ == '__main__':
    greentest.main()
