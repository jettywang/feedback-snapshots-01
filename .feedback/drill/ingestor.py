'''Single idempotent ingestor per broker: staging in, takeover once.

One process per broker consumes the staging queue and forwards each business id
to the takeover queue exactly once, gated by the durable seen-set. A duplicate
staging delivery from a replay is acknowledged and dropped. Forwarding uses
publisher confirms; if the connection drops before the confirm, the unforwarded
claim is released and the broker redelivers the staging message on reconnect.
'''
from __future__ import annotations

import argparse
import json
import signal
import sys
import time

import pika
import pika.exceptions

from seenstore import SeenStore
from topology import DRILL_HEADER, connect, declare_topology, queue_depth

_STOP = False


def _handle_signal(_signum, _frame) -> None:
    global _STOP
    _STOP = True


class Ingestor:

    def __init__(self, role: str, experiment: str, seen_path: str,
                 bind_unroutable: bool) -> None:
        self.role = role
        self.experiment = experiment
        self.seen = SeenStore(seen_path)
        self.bind_unroutable = bind_unroutable
        self.connection = None
        self.channel = None
        self.names = {}
        self.forwarded = 0
        self.duplicates = 0
        self.reconnects = 0

    def _open(self) -> None:
        self.connection = connect(self.role)
        self.channel = self.connection.channel()
        self.channel.confirm_delivery()
        self.channel.basic_qos(prefetch_count=100)
        self.names = declare_topology(self.channel, self.experiment,
                                      self.bind_unroutable)
        # Claims from a dead channel have no confirmed forward.
        released = self.seen.release_unforwarded()
        if released:
            print(f'[ingestor-{self.role}] released {released} unforwarded '
                  'claim(s) for redelivery', flush=True)

    def _forward(self, properties: pika.BasicProperties, body: bytes) -> None:
        # Default exchange routes by queue name straight into takeover,
        # bypassing the named exchange so staging cannot see the forward.
        self.channel.basic_publish('', self.names['takeover_queue'], body,
                                   properties, mandatory=True)

    def run(self, idle_seconds: float) -> dict:
        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)
        self._open()
        last_message = time.monotonic()
        while not _STOP:
            try:
                method, properties, body = self.channel.basic_get(
                    self.names['staging_queue'], auto_ack=False)
            except (pika.exceptions.AMQPConnectionError,
                    pika.exceptions.StreamLostError, OSError) as error:
                print(f'[ingestor-{self.role}] connection lost: {error!r}',
                      flush=True)
                self._reconnect()
                last_message = time.monotonic()
                continue
            if method is None:
                if time.monotonic() - last_message >= idle_seconds:
                    break
                time.sleep(0.05)
                continue
            last_message = time.monotonic()
            biz_id = (properties.headers or {}).get(DRILL_HEADER) \
                or properties.message_id
            if not self.seen.claim(biz_id):
                self.channel.basic_ack(method.delivery_tag)
                self.duplicates += 1
                continue
            try:
                self._forward(properties, body)
            except pika.exceptions.UnroutableError:
                # The takeover binding always exists; a return is a defect.
                self.seen.release_unforwarded()
                raise
            except (pika.exceptions.AMQPConnectionError,
                    pika.exceptions.StreamLostError, OSError) as error:
                print(f'[ingestor-{self.role}] forward unconfirmed: '
                      f'{error!r}', flush=True)
                self._reconnect()
                continue
            self.seen.mark_forwarded(biz_id)
            self.channel.basic_ack(method.delivery_tag)
            self.forwarded += 1
        return self.close()

    def _reconnect(self) -> None:
        try:
            if self.connection and self.connection.is_open:
                self.connection.close()
        except Exception:
            pass
        self.connection = None
        self.reconnects += 1
        self._open()

    def close(self) -> dict:
        depth = None
        try:
            depth = queue_depth(self.channel, self.names['staging_queue'])
        except Exception:
            pass
        try:
            if self.connection and self.connection.is_open:
                self.connection.close()
        except Exception:
            pass
        seen_forwarded = self.seen.count_forwarded()
        self.seen.close()
        return {
            'role': self.role,
            'forwarded': self.forwarded,
            'duplicates_dropped': self.duplicates,
            'reconnects': self.reconnects,
            'seen_forwarded': seen_forwarded,
            'staging_depth_at_exit': depth,
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--role', required=True, choices=('old', 'new'))
    parser.add_argument('--experiment', required=True)
    parser.add_argument('--seen-db', required=True)
    parser.add_argument('--idle-seconds', type=float, default=30.0)
    parser.add_argument('--bind-unroutable', action='store_true')
    args = parser.parse_args()
    ingestor = Ingestor(args.role, args.experiment, args.seen_db,
                        args.bind_unroutable)
    try:
        summary = ingestor.run(args.idle_seconds)
    except BaseException:
        import traceback
        traceback.print_exc()
        sys.stdout.flush()
        sys.stderr.flush()
        raise
    print('INGESTOR ' + json.dumps(summary, sort_keys=True), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
