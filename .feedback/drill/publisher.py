'''Reliable publisher: one checkable result per request, replay after a drop.

Publishing targets the durable staging queue with publisher confirms and
mandatory=true. A routable request is confirmed once it reaches staging; the
ingestor then owns its single delivery to takeover. A request the exchange
cannot route is returned, written to the returned queue as its own result, and
recorded RETURNED, so it is never overwritten by the ACKs of the rest of the
batch. A connection lost before the confirm leaves the row inflight; reopening
the outbox replays it, and the ingestor's seen-set makes the replay safe.
'''
from __future__ import annotations

import argparse
import json
import socket
import struct
import time

import pika
import pika.exceptions

from outbox import (Outbox, STATE_CONFIRMED, STATE_NACKED, STATE_RETURNED)
from topology import DRILL_HEADER, connect, declare_topology


def _properties(biz_id: str) -> pika.BasicProperties:
    return pika.BasicProperties(
        delivery_mode=pika.DeliveryMode.Persistent,
        message_id=biz_id,
        headers={DRILL_HEADER: biz_id},
        content_type='application/json')


class ReliablePublisher:

    def __init__(self, role: str, experiment: str, sender: str,
                 outbox: Outbox, bind_unroutable: bool) -> None:
        self.role = role
        self.experiment = experiment
        self.sender = sender
        self.outbox = outbox
        self.bind_unroutable = bind_unroutable
        self.connection = None
        self.channel = None
        self.names = {}
        self.reconnects = 0
        self.drops_injected = 0

    def open(self) -> None:
        self.connection = connect(self.role)
        self.channel = self.connection.channel()
        self.channel.confirm_delivery()
        self.names = declare_topology(self.channel, self.experiment,
                                      self.bind_unroutable)

    def close(self) -> None:
        if self.connection is not None and self.connection.is_open:
            self.connection.close()

    def inject_drop(self) -> None:
        '''Tear the TCP stream down without an AMQP close handshake.

        Mirrors a broker or network failure while confirms are still in flight:
        no Close frame is exchanged, exactly the window the drill targets.
        '''
        sock = self.connection._impl._transport._sock
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack('ii', 1, 0))
        except OSError:
            pass
        sock.shutdown(socket.SHUT_RDWR)
        self.drops_injected += 1

    def _store_return(self, error: pika.exceptions.UnroutableError) -> None:
        for message in error.messages:
            self.channel.basic_publish(
                '', self.names['returned_queue'], message.body,
                message.properties, mandatory=True)

    def publish_once(self, row) -> str:
        biz_id = row['biz_id']
        self.outbox.mark_inflight(biz_id)
        try:
            self.channel.basic_publish(self.names['exchange'],
                                       row['routing_key'], row['body'],
                                       _properties(biz_id), mandatory=True)
        except pika.exceptions.UnroutableError as error:
            # Persist the returned message on its own queue. This republish is
            # itself confirmed; a failure here propagates and the row replays.
            self._store_return(error)
            self.outbox.mark_terminal(biz_id, STATE_RETURNED,
                                      f'returned: {error}')
            return STATE_RETURNED
        except pika.exceptions.NackError as error:
            self.outbox.mark_terminal(biz_id, STATE_NACKED, f'nack: {error}')
            return STATE_NACKED
        except (pika.exceptions.AMQPConnectionError,
                pika.exceptions.StreamLostError, OSError) as error:
            print(f'[{self.sender}] connection lost before confirm: {error!r}',
                  flush=True)
            raise
        self.outbox.mark_terminal(biz_id, STATE_CONFIRMED, 'staging ack')
        return STATE_CONFIRMED

    def settle_all(self, drop_after: int = 0) -> dict[str, int]:
        settled = {
            STATE_CONFIRMED: 0,
            STATE_RETURNED: 0,
            STATE_NACKED: 0,
        }
        published_this_connection = 0
        for _ in range(20):
            work = self.outbox.next_work()
            if not work:
                break
            for row in work:
                just_dropped = False
                if (drop_after and published_this_connection >= drop_after
                        and self.drops_injected == 0):
                    self.inject_drop()
                    just_dropped = True
                # After a drop, attempt the publish on the torn socket so the
                # failure lands in the unconfirmed window; do not reconnect first.
                if not just_dropped and (
                        self.connection is None
                        or not self.connection.is_open):
                    self._reconnect()
                    published_this_connection = 0
                try:
                    state = self.publish_once(row)
                except (pika.exceptions.AMQPConnectionError,
                        pika.exceptions.StreamLostError, OSError):
                    self._reconnect()
                    published_this_connection = 0
                    state = self.publish_once(self._row_for(row['biz_id']))
                settled[state] += 1
                published_this_connection += 1
        if self.outbox.next_work():
            raise RuntimeError('work remains after the replay pass limit')
        return settled

    def _row_for(self, biz_id: str):
        for row in self.outbox.next_work():
            if row['biz_id'] == biz_id:
                return row
        raise RuntimeError(f'row {biz_id} disappeared from the outbox')

    def _reconnect(self) -> None:
        try:
            self.close()
        except Exception:
            pass
        self.connection = None
        recovered = self.outbox.reopen_inflight()
        self.open()
        self.reconnects += 1
        print(f'[{self.sender}] reconnected to {self.role}; '
              f'{recovered} inflight row(s) reopened for replay', flush=True)


def _load_requests(path: str) -> list[dict]:
    with open(path, encoding='utf-8') as handle:
        return json.load(handle)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--role', required=True, choices=('old', 'new'))
    parser.add_argument('--experiment', required=True)
    parser.add_argument('--sender', required=True)
    parser.add_argument('--requests', required=True)
    parser.add_argument('--outbox', required=True)
    parser.add_argument('--bind-unroutable', action='store_true')
    parser.add_argument('--drop-after', type=int, default=0)
    parser.add_argument('--replay-returned', action='store_true')
    args = parser.parse_args()

    outbox = Outbox(args.outbox)
    if args.replay_returned:
        reopened = outbox.replay_returned()
        print(f'[{args.sender}] replaying {reopened} returned request(s) '
              'after the binding was added', flush=True)
    else:
        for request in _load_requests(args.requests):
            outbox.add_pending(request['biz_id'], args.sender, args.role,
                               request['batch_no'], request['routing_key'],
                               json.dumps(request,
                                          separators=(',', ':')).encode())

    publisher = ReliablePublisher(args.role, args.experiment, args.sender,
                                  outbox, args.bind_unroutable)
    start = time.monotonic()
    publisher.open()
    settled = publisher.settle_all(drop_after=args.drop_after)
    elapsed = time.monotonic() - start
    publisher.close()
    summary = {
        'sender': args.sender,
        'role': args.role,
        'elapsed_s': round(elapsed, 4),
        'reconnects': publisher.reconnects,
        'drops_injected': publisher.drops_injected,
        'settled': settled,
        'outbox': outbox.counts(),
    }
    print('RESULT ' + json.dumps(summary, sort_keys=True), flush=True)
    outbox.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
