"""Redis-backed idempotency, effect ledger and terminal-state registry.

Two independent Redis generations both carry copies of every task during the
dual-write window.  The business-key claim lives on the *authority* instance
(the new generation by default, exactly like the migration's target) and is
the single gate that turns at-least-once delivery (dual copies, retries and
Kombu unacked restoration) into **one effective execution per business
number**.

Terminal records are mirrored to the other generation so a terminal state is
queryable from either Redis.  Every transition is also appended to a log.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .metrics import now_ms

#: Claim outcomes.
WON_NEW = 'new'
WON_REACQUIRED = 'reacquired'
LOST_IN_FLIGHT = 'in_flight'
LOST_TERMINAL = 'terminal'

TERMINAL_STATES = ('succeeded', 'failed', 'dead')
RETRYABLE_STATES = ('requeued',)


def dumps(record: dict[str, Any]) -> str:
    return json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def loads(raw: str | bytes | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode('utf-8')
    try:
        value = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


@dataclass
class ClaimResult:
    won: bool
    kind: str
    biz: str
    attempts: int
    record: dict[str, Any]

    @property
    def terminal(self) -> bool:
        return self.kind == LOST_TERMINAL

    @property
    def in_flight(self) -> bool:
        return self.kind == LOST_IN_FLIGHT


class StateStore:
    """All keys are namespaced by the run prefix ``pcl:<run_id>:``."""

    def __init__(self, authority, prefix: str, mirror=None,
                 lease_ms: float = 5000.0):
        self.client = authority
        self.mirror = mirror
        self.prefix = prefix.rstrip(':')
        self.lease_ms = lease_ms
        self.k_idem = f'{self.prefix}:idem'
        self.k_effect = f'{self.prefix}:effect'
        self.k_effect_seq = f'{self.prefix}:effect_seq'
        self.k_terminal = f'{self.prefix}:terminal'
        self.k_terminal_log = f'{self.prefix}:terminal_log'
        self.k_dead = f'{self.prefix}:dead'
        self.k_starts = f'{self.prefix}:starts'
        self.k_phase = f'{self.prefix}:phase'
        self.k_stop = f'{self.prefix}:stop'

    # ------------------------------------------------------------------ setup
    def purge(self, *clients) -> int:
        """Delete every key of this run prefix on the given clients."""
        total = 0
        for client in (self.client, self.mirror, *clients):
            if client is None:
                continue
            for key in client.scan_iter(match=f'{self.prefix}:*', count=500):
                total += int(client.delete(key))
        return total

    def set_phase(self, phase: str) -> None:
        self.client.set(self.k_phase, phase)

    def get_phase(self) -> str | None:
        return self.client.get(self.k_phase)

    def request_stop(self) -> None:
        self.client.set(self.k_stop, '1')

    def stop_requested(self) -> bool:
        return bool(self.client.get(self.k_stop))

    # ------------------------------------------------------- consumer starts
    def record_start(self, row: dict[str, Any], side_client=None,
                     side: str | None = None) -> None:
        encoded = dumps(row)
        self.client.rpush(self.k_starts, encoded)
        if side_client is not None and side is not None:
            side_client.rpush(f'{self.prefix}:starts_{side}', encoded)

    def start_records(self) -> list[dict[str, Any]]:
        return [r for raw in self.client.lrange(self.k_starts, 0, -1)
                if (r := loads(raw)) is not None]

    def side_start_records(self, side: str, client) -> list[dict[str, Any]]:
        key = f'{self.prefix}:starts_{side}'
        return [r for raw in client.lrange(key, 0, -1)
                if (r := loads(raw)) is not None]

    # ------------------------------------------------------------- idempotency
    def claim(self, biz: str, owner: str, side: str, *,
             redelivered: bool = False, delivery_tag: str = '',
             now: float | None = None) -> ClaimResult:
        """Atomically claim the business key for this delivery.

        ``HSETNX`` is the cross-process gate: exactly one of the dual-write
        mirrors / racing replicas creates the claim.  A redelivered message
        (Kombu restored an unacked / rejected message) or a claim past its lease
        may reacquire so an in-flight task is never lost.
        """
        now = now if now is not None else now_ms()
        initial = {
            'biz': biz, 'owner': owner, 'side': side,
            'attempts': 1, 'status': 'processing',
            'claimed_at_ms': round(now, 3),
            'delivery_tag': delivery_tag,
        }
        # HSETNX is the cross-process gate; the common first-delivery path is
        # a single round trip.
        created = self.client.hsetnx(self.k_idem, biz, dumps(initial))
        if int(created) == 1:
            return ClaimResult(True, WON_NEW, biz, 1, initial)

        existing = loads(self.client.hget(self.k_idem, biz)) or initial
        status = existing.get('status', 'processing')
        attempts = int(existing.get('attempts', 1))
        if status in ('succeeded', 'dead'):
            return ClaimResult(False, LOST_TERMINAL, biz, attempts, existing)

        claimed_at = float(existing.get('claimed_at_ms', now))
        stale = (now - claimed_at) > self.lease_ms
        if redelivered or stale:
            attempts += 1
            existing.update({
                'owner': owner, 'side': side, 'attempts': attempts,
                'status': 'processing', 'claimed_at_ms': round(now, 3),
                'delivery_tag': delivery_tag,
                'redelivery': True,
            })
            self.client.hset(self.k_idem, biz, dumps(existing))
            return ClaimResult(True, WON_REACQUIRED, biz, attempts, existing)

        return ClaimResult(False, LOST_IN_FLIGHT, biz, attempts, existing)

    # ------------------------------------------------------- effects / terminal
    def _mirror_terminal(self, record: dict[str, Any]) -> None:
        if self.mirror is None:
            return
        try:
            self.mirror.hset(self.k_terminal, record['biz'], dumps(record))
            if record.get('state') == 'dead':
                self.mirror.sadd(self.k_dead, record['biz'])
            effect = self.client.hget(self.k_effect, record['biz'])
            if effect is not None:
                self.mirror.hset(self.k_effect, record['biz'], effect)
        except Exception:  # mirror is best-effort; authority remains queryable
            pass

    def mark_terminal(self, biz: str, state: str, *, owner: str = '',
                      side: str = '', attempts: int = 1,
                      wait_ms: float | None = None, reason: str = '',
                      extra: dict[str, Any] | None = None) -> dict[str, Any]:
        assert state in ('succeeded', 'requeued', 'failed', 'dead'), state
        previous = loads(self.client.hget(self.k_terminal, biz)) or {}
        history = previous.get('history', [])
        transition = {'state': state, 'ts_ms': round(now_ms(), 3),
                      'owner': owner, 'side': side, 'attempts': attempts,
                      'reason': reason}
        history.append(transition)
        record = {
            'biz': biz, 'state': state, 'owner': owner, 'side': side,
            'attempts': attempts, 'wait_ms': wait_ms, 'reason': reason,
            'updated_at_ms': round(now_ms(), 3), 'history': history[-12:],
        }
        if extra:
            record.update(extra)
        encoded = dumps(record)
        self.client.hset(self.k_terminal, biz, encoded)
        self.client.rpush(self.k_terminal_log, encoded)
        if state == 'dead':
            self.client.sadd(self.k_dead, biz)
        # Keep the claim gate authoritative for later deliveries.
        claim = loads(self.client.hget(self.k_idem, biz))
        if claim is not None:
            claim['status'] = state
            claim['attempts'] = attempts
            self.client.hset(self.k_idem, biz, dumps(claim))
        self._mirror_terminal(record)
        return record

    def record_retry(self, biz: str, *, owner: str, side: str, attempts: int,
                     reason: str) -> dict[str, Any]:
        return self.mark_terminal(
            biz, 'requeued', owner=owner, side=side, attempts=attempts,
            reason=reason)

    def complete_succeeded(self, biz: str, *, owner: str, side: str,
                           attempts: int = 1, wait_ms: float | None = None,
                           **extra) -> tuple[dict[str, Any], bool]:
        """Record the one effective execution for a business number.

        Returns the effect record and whether this call created it.  A second
        completion (e.g. a duplicated redelivery that raced past the claim)
        returns the existing effect and ``False``.
        """
        existing = loads(self.client.hget(self.k_effect, biz))
        if existing is not None:
            self.mark_terminal(biz, 'succeeded', owner=owner, side=side,
                               attempts=attempts, wait_ms=wait_ms,
                               extra={'effect_seq': existing.get('seq')})
            return existing, False
        seq = int(self.client.incr(self.k_effect_seq))
        effect = {
            'biz': biz, 'seq': seq, 'owner': owner, 'side': side,
            'ts_ms': round(now_ms(), 3), 'wait_ms': wait_ms,
        }
        effect.update(extra)
        self.client.hset(self.k_effect, biz, dumps(effect))
        self.mark_terminal(biz, 'succeeded', owner=owner, side=side,
                           attempts=attempts, wait_ms=wait_ms,
                           extra={'effect_seq': seq})
        return effect, True

    def get_terminal(self, biz: str) -> dict[str, Any] | None:
        record = loads(self.client.hget(self.k_terminal, biz))
        if record is not None:
            return record
        if self.mirror is not None:
            return loads(self.mirror.hget(self.k_terminal, biz))
        return None

    def terminal_map(self, client=None) -> dict[str, dict[str, Any]]:
        source = client or self.client
        return {biz: rec for biz, raw in source.hgetall(self.k_terminal).items()
                if (rec := loads(raw)) is not None}

    def effect_map(self) -> dict[str, dict[str, Any]]:
        return {biz: rec for biz, raw in self.client.hgetall(self.k_effect).items()
                if (rec := loads(raw)) is not None}

    def dead_biz(self) -> set[str]:
        return set(self.client.smembers(self.k_dead))

    def effect_seq_total(self) -> int:
        return int(self.client.get(self.k_effect_seq) or 0)
