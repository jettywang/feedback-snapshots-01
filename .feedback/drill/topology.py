'''Shared topology, names and connection helpers for the cutover drill.

Two independent RabbitMQ brokers are reached through the LAB_OLD_* and
LAB_NEW_* environment variables. Every object name carries the experiment id
so repeated drills never read each other's state.

The pipeline is staging -> ingestor -> takeover. Publishers get a durable
confirm once a message reaches staging; a single ingestor per broker forwards
each business id to takeover exactly once, so a replay after a lost connection
can duplicate staging without ever duplicating takeover. Unroutable messages
are returned by mandatory publishing and written to the returned queue rather
than silently dropped.
'''
from __future__ import annotations

import os

import pika

ROUTABLE_KEY = 'orders'
UNROUTABLE_KEY = 'orders.pending-binding'
DRILL_HEADER = 'x-drill-biz-id'


def broker_host(role: str) -> tuple[str, int]:
    host = os.environ[f'LAB_{role.upper()}_HOST']
    port = int(os.environ.get(f'LAB_{role.upper()}_PORT', '5672'))
    return host, port


def connect(role: str) -> pika.BlockingConnection:
    host, port = broker_host(role)
    params = pika.ConnectionParameters(
        host=host,
        port=port,
        credentials=pika.PlainCredentials(os.environ['LAB_USER'],
                                          os.environ['LAB_PASSWORD']),
        connection_attempts=5,
        retry_delay=1,
        socket_timeout=10,
        heartbeat=30,
        blocked_connection_timeout=30,
    )
    return pika.BlockingConnection(params)


def names(experiment: str) -> dict[str, str]:
    prefix = f'pika.cutover.{experiment}'
    return {
        'exchange': f'{prefix}.direct',
        'staging_queue': f'{prefix}.staging',
        'takeover_queue': f'{prefix}.takeover',
        'returned_queue': f'{prefix}.returned',
        'routable_key': ROUTABLE_KEY,
        'unroutable_key': UNROUTABLE_KEY,
    }


def declare_topology(channel, experiment: str,
                     bind_unroutable: bool) -> dict[str, str]:
    n = names(experiment)
    channel.exchange_declare(n['exchange'], 'direct', durable=True)
    for queue in (n['staging_queue'], n['takeover_queue'],
                  n['returned_queue']):
        channel.queue_declare(queue, durable=True)
    # Only staging binds the named exchange. The ingestor and migration write
    # takeover through the default exchange by queue name, so a forwarded
    # message cannot fan back into staging and loop.
    channel.queue_bind(n['staging_queue'], n['exchange'], n['routable_key'])
    if bind_unroutable:
        channel.queue_bind(n['staging_queue'], n['exchange'],
                           n['unroutable_key'])
    return n


def queue_depth(channel, queue: str) -> int:
    frame = channel.queue_declare(queue, durable=True, passive=True)
    return frame.method.message_count
