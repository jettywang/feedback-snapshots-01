"""TLS-terminating port forwarder with a resizable handshake quota.

Each forwarder owns exactly one :class:`HandshakeQuota`.  A quota slot is
held only while a TLS handshake is in progress:

* established sessions hold no slot, so shrinking the limit can never
  reclassify them as waiters or disconnect them;
* a failed handshake returns exactly the slot it took -- no more, no less;
* closing an old session touches no quota, so it can never release a slot
  that belongs to another connection;
* separate forwarders never share a quota, so an incident on one port
  cannot make a healthy port wait for handshake capacity.
"""

import eventlet
import socket
from eventlet import hubs
from eventlet.green import ssl


class HandshakeQuota:
    """Bounds how many TLS handshakes may be in progress at one time.

    The limit may be changed at runtime with :meth:`resize`; resizing only
    affects future acquisitions and never interrupts handshakes already in
    progress or sessions already established.
    """

    def __init__(self, limit):
        if limit < 0:
            raise ValueError('handshake limit must be >= 0, got %r' % (limit,))
        self._limit = limit
        self._inflight = 0
        self._idle = eventlet.Event()

    @property
    def limit(self):
        return self._limit

    @property
    def inflight(self):
        """Number of handshakes currently in progress.

        This is the only occupancy the quota tracks; established sessions
        and finished connections hold nothing.
        """
        return self._inflight

    def resize(self, limit):
        """Change the limit for future handshakes.

        Never touches in-progress handshakes or established sessions; in
        particular, shrinking never kills or reclassifies existing work.
        """
        if limit < 0:
            raise ValueError('handshake limit must be >= 0, got %r' % (limit,))
        self._limit = limit
        self._wake_waiters()

    def _wake_waiters(self):
        idle, self._idle = self._idle, eventlet.Event()
        idle.send(None)

    def acquire(self, timeout=None):
        """Take one handshake slot.

        Returns True once a slot is held, or False if no slot became
        available within *timeout* seconds.
        """
        ok = False
        with eventlet.Timeout(timeout, False):
            while True:
                idle = self._idle
                if self._inflight < self._limit:
                    break
                idle.wait()
            self._inflight += 1
            ok = True
        return ok

    def release(self):
        """Return the slot taken by one successful :meth:`acquire`.

        Every acquired slot must be released exactly once by its holder.
        """
        if self._inflight <= 0:
            raise RuntimeError('HandshakeQuota released without a held slot')
        self._inflight -= 1
        self._wake_waiters()


class TlsForwarder:
    """Accepts TLS clients on one port and forwards them to a TCP upstream.

    The handshake quota is per forwarder: ports never contend with each
    other for handshake capacity.
    """

    def __init__(self, listen_addr, upstream_addr, certfile, keyfile,
                 handshake_limit=10, handshake_timeout=10.0, queue_timeout=5.0):
        self.upstream_addr = upstream_addr
        self.certfile = certfile
        self.keyfile = keyfile
        self.quota = HandshakeQuota(handshake_limit)
        self.handshake_timeout = handshake_timeout
        self.queue_timeout = queue_timeout
        self.listener = eventlet.listen(listen_addr)
        self.handshakes_started = 0
        self.handshakes_succeeded = 0
        self.handshakes_failed = 0
        self.queue_timeouts = 0
        self.peak_inflight = 0
        self.wait_latencies = []

    @property
    def address(self):
        return self.listener.getsockname()

    def serve(self):
        while True:
            client, addr = self.listener.accept()
            eventlet.spawn_n(self.handle, client)

    def handle(self, client):
        clock = hubs.get_hub().clock
        queued_at = clock()
        if not self.quota.acquire(timeout=self.queue_timeout):
            self.queue_timeouts += 1
            client.close()
            return
        self.wait_latencies.append(clock() - queued_at)
        self.handshakes_started += 1
        self.peak_inflight = max(self.peak_inflight, self.quota.inflight)
        try:
            tls = ssl.wrap_socket(
                client, self.keyfile, self.certfile,
                server_side=True, do_handshake_on_connect=False)
            tls.settimeout(self.handshake_timeout)
            try:
                tls.do_handshake()
            except Exception:
                self.handshakes_failed += 1
                try:
                    tls.close()
                except Exception:
                    pass
                return
        finally:
            # The slot belongs to the handshake alone: success or failure,
            # it is returned exactly once, right here.  Everything after
            # this point -- the whole lifetime of the established session --
            # holds no quota at all.
            self.quota.release()
        self.handshakes_succeeded += 1
        try:
            upstream = eventlet.connect(self.upstream_addr)
        except Exception:
            tls.close()
            return
        self._pump(tls, upstream)

    @staticmethod
    def _pump(tls, upstream):
        def forward(source, dest, done):
            try:
                while True:
                    data = source.recv(32384)
                    if not data:
                        break
                    dest.sendall(data)
            except Exception:
                pass
            finally:
                if not done.ready():
                    done.send(None)

        done = eventlet.Event()
        pumps = [
            eventlet.spawn(forward, tls, upstream, done),
            eventlet.spawn(forward, upstream, tls, done),
        ]
        done.wait()
        # Nudge the surviving direction to finish and reap both greenthreads
        # before closing, so none is left trampolining on a closed socket.
        for sock in (tls, upstream):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
        with eventlet.Timeout(2.0, False):
            for gt in pumps:
                gt.wait()
        tls.close()
        upstream.close()

    def close(self):
        self.listener.close()


if __name__ == '__main__':
    # Forward TLS on localhost:7000 to a plain-TCP service on localhost:22.
    forwarder = TlsForwarder(
        ('localhost', 7000), ('localhost', 22),
        certfile='server.crt', keyfile='server.key',
        handshake_limit=4)
    print('TLS forwarder listening on', forwarder.address)
    forwarder.serve()
