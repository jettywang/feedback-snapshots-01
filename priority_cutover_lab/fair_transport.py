"""Aging-aware fair priority channel built on Kombu's Redis transport.

Kombu's Redis channel stores each priority step as a separate list and the
``POP_UNACKED`` Lua script scans those lists in ascending ``priority_steps``
order (lowest band first).  This subclass keeps the exact same key encoding,
unacked recording and restore protocol, but reorders the band keys handed to
the pop script before every synchronous pop using
:class:`~priority_cutover_lab.policy.FairnessPolicy`:

* healthy urgent bands are served first (new urgent P99 stays far below 150 ms);
* a lower band whose oldest message has aged past ``pcl_promote_after_ms`` is
  promoted ahead of urgent work (already-queued low tasks start within the
  2 s budget);
* after a short run of high-band pops a lower band gets a fair slice.

Only the single-queue pop path used by the drill is reordered; multi-queue
pops and the async BRPOP path fall back to the upstream ordering.
"""
from __future__ import annotations

import json
import logging

from kombu.transport import redis as redis_transport

from .config import PROMOTE_AFTER_MS, FAIR_SLICE_STREAK
from .policy import BandView, FairnessPolicy

logger = logging.getLogger('priority_cutover_lab.fair_transport')


class FairPriorityChannel(redis_transport.Channel):
    """Redis channel with aging-aware fair band selection."""

    #: Milliseconds a lower-band message may wait before promotion.
    pcl_promote_after_ms = PROMOTE_AFTER_MS
    #: Consecutive high-band pops before a lower-band fair slice.
    pcl_fair_slice_streak = FAIR_SLICE_STREAK
    #: Enable the reordering (can be disabled per connection).
    pcl_fair_enabled = True

    from_transport_options = redis_transport.Channel.from_transport_options + (
        'pcl_promote_after_ms',
        'pcl_fair_slice_streak',
        'pcl_fair_enabled',
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pcl_high_streak = 0
        #: Band keys in the order of the in-flight pop's KEYS segment.
        self._pcl_band_keys: list[str] = []
        self._pcl_last_decision = None
        self._pcl_policy = FairnessPolicy(
            promote_after_ms=float(self.pcl_promote_after_ms),
            fair_slice_streak=int(self.pcl_fair_slice_streak),
        )

    # ------------------------------------------------------------- state read
    def _pcl_band_views(self, queue: str, client) -> list[BandView]:
        """Snapshot depth and oldest-message age for every priority band."""
        keys = [self._q_for_pri(queue, pri) for pri in self.priority_steps]
        pipe = client.pipeline()
        for key in keys:
            pipe.llen(key)
            pipe.lindex(key, -1)
        replies = pipe.execute()
        views: list[BandView] = []
        for index, (step, key) in enumerate(zip(self.priority_steps, keys)):
            depth = int(replies[2 * index] or 0)
            oldest_raw = replies[2 * index + 1]
            age_ms = None
            if oldest_raw is not None:
                age_ms = self._pcl_oldest_age_ms(oldest_raw)
            views.append(BandView(
                canonical_index=index, step=int(step), key=key,
                depth=depth, oldest_age_ms=age_ms,
            ))
        return views

    @staticmethod
    def _pcl_oldest_age_ms(raw) -> float | None:
        try:
            item = json.loads(raw if isinstance(raw, str)
                              else raw.decode('utf-8'))
            headers = item.get('headers') or {}
            enqueued = headers.get('x-enqueued-ms')
            if enqueued is None:
                props = item.get('properties') or {}
                enqueued = (props.get('headers') or {}).get('x-enqueued-ms')
            if enqueued is None:
                return None
            from .metrics import now_ms
            return max(0.0, now_ms() - float(enqueued))
        except Exception:  # noqa: BLE001 - malformed/non-kombu item: no aging
            return None

    # ------------------------------------------------------- pop key ordering
    def _pop_unacked_args(self, queues, record):
        keys, args = super()._pop_unacked_args(queues, record)
        self._pcl_band_keys = []
        self._pcl_last_decision = None
        if not self.pcl_fair_enabled or len(queues) != 1:
            return keys, args

        queue = queues[0]
        nqueues = len(queues)
        nlists = len(self.priority_steps) * nqueues
        band_start = 2  # keys[0]=unacked hash, keys[1]=unacked index
        band_end = band_start + nlists
        canonical_band_keys = keys[band_start:band_end]
        try:
            with self.conn_or_acquire() as client:
                views = self._pcl_band_views(queue, client)
            decision = self._pcl_policy.decide(views, self._pcl_high_streak)
        except Exception:  # noqa: BLE001 - scheduling must never break delivery
            logger.debug('fair band snapshot failed; using upstream order',
                         exc_info=True)
            self._pcl_band_keys = canonical_band_keys
            return keys, args

        ordered_keys = [canonical_band_keys[i] for i in decision.order]
        keys = keys[:band_start] + ordered_keys + keys[band_end:]
        self._pcl_band_keys = ordered_keys
        self._pcl_last_decision = decision
        self._pcl_high_streak = decision.high_streak
        return keys, args

    # ------------------------------------------------------------ put-back map
    def _put_back(self, queue, position, item, tag):
        if self._pcl_band_keys and 1 <= int(position) <= len(self._pcl_band_keys):
            # The band key is taken from the in-flight pop's KEYS segment, so
            # it already carries the same global prefix the pop script used.
            pri_key = self._pcl_band_keys[int(position) - 1]
            prefix = self.global_keyprefix or ''
            keys = [
                self.unacked_key,
                prefix + self.unacked_index_key,
                pri_key,
                prefix + self._wake_key(queue),
            ]
            with self.conn_or_acquire() as client:
                self._put_back_script(
                    keys=keys, args=[tag, item, self._pop_score], client=client)
            return
        return super()._put_back(queue, position, item, tag)


class FairRedisTransport(redis_transport.Transport):
    """Kombu Redis transport using :class:`FairPriorityChannel`."""

    Channel = FairPriorityChannel


def register_fair_transport() -> str:
    from kombu.transport import TRANSPORT_ALIASES

    TRANSPORT_ALIASES['pclredis'] = (
        'priority_cutover_lab.fair_transport:FairRedisTransport')
    return 'pclredis'


def fair_url(endpoint) -> str:
    return f'pclredis://{endpoint.host}:{endpoint.port}/{endpoint.db}'
