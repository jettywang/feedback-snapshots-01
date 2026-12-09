"""Monotonic execution attempts and fenced failure accounting.

During an online Redis cutover the same business job id can be present on two
independent Redis servers and a failure notification for an older execution can
arrive after the authoritative side has already run a newer attempt.  RQ's
``retries_left`` field alone cannot distinguish "the same failure report
arrived twice" from "this is a new execution".

This module adds two pieces of state, both stored in the job's own Redis hash
namespace so they travel with the job during migration:

* the ``attempt`` hash field is the monotonic ordinal of the latest execution
  round that started for the job (1-based);
* the ``<job-key>:failure-ledger`` hash maps an attempt ordinal to the
  execution/notification token whose failure was already accounted for.

Failure reports are therefore applied exactly once per attempt and rejected
(``stale``) when they belong to an older round than the job's current attempt.
The primitives are implemented as atomic Lua scripts so concurrent or replayed
notifications cannot double-consume a retry opportunity.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from redis import Redis

from .job import Job

ATTEMPT_FIELD = 'attempt'
LEDGER_SUFFIX = ':failure-ledger'

#: Atomic fence check used by the worker failure path and the cutover relay.
#:
#: KEYS[1] = job hash (``rq:job:<id>``)
#: KEYS[2] = per-job failure ledger hash
#: ARGV[1] = report attempt ordinal (empty string for an unnumbered legacy report)
#: ARGV[2] = execution id / notification token recorded for the attempt
#: ARGV[3] = ledger TTL in seconds (0 keeps the ledger forever)
#:
#: Returns one of:
#:   ``applied``   - this report owns the attempt's failure accounting now
#:   ``duplicate`` - a report for the same attempt was already claimed
#:   ``stale``     - the job has advanced to a newer attempt
#:   ``legacy``    - the report carries no attempt identity (preserve old behavior)
CLAIM_FAILURE_SCRIPT = """
if ARGV[1] == '' then
  return 'legacy'
end
local att = tonumber(ARGV[1])
if att == nil then
  return 'legacy'
end
local cur = tonumber(redis.call('HGET', KEYS[1], 'attempt') or '0') or 0
if att < cur then
  return 'stale'
end
if redis.call('HEXISTS', KEYS[2], ARGV[1]) == 1 then
  return 'duplicate'
end
redis.call('HSET', KEYS[2], ARGV[1], ARGV[2])
local ttl = tonumber(ARGV[3]) or 0
if ttl > 0 then
  redis.call('EXPIRE', KEYS[2], ttl)
end
return 'applied'
"""

#: Atomic fenced accounting for a failure ingress on the authoritative side.
#:
#: Performs the same budget transition as ``Job.retry()`` / terminal failure
#: but guards it with the attempt fence in one server-side transaction.
#:
#: KEYS[1] = job hash, KEYS[2] = ledger hash
#: ARGV[1] = attempt ordinal ('' for legacy)
#: ARGV[2] = execution/notification token
#: ARGV[3] = ledger TTL seconds
#:
#: Returns a status string prefixed with the decision and, for budget
#: transitions, the remaining ``retries_left`` value:
#:   stale|duplicate|legacy
#:   retried:<remaining>   - one retry opportunity consumed, job may be requeued
#:   terminal             - no budget left, the job must land in FailedJobRegistry
APPLY_FAILURE_SCRIPT = """
if ARGV[1] == '' then
  local rl = redis.call('HGET', KEYS[1], 'retries_left')
  if rl == false or tonumber(rl) == nil or tonumber(rl) <= 0 then
    redis.call('HSET', KEYS[1], 'status', 'failed')
    return 'terminal'
  end
  local remaining = tonumber(rl) - 1
  redis.call('HSET', KEYS[1], 'retries_left', remaining)
  return 'retried:' .. tostring(remaining)
end
local att = tonumber(ARGV[1])
if att == nil then
  return 'legacy'
end
local cur = tonumber(redis.call('HGET', KEYS[1], 'attempt') or '0') or 0
if att < cur then
  return 'stale'
end
if redis.call('HEXISTS', KEYS[2], ARGV[1]) == 1 then
  return 'duplicate'
end
redis.call('HSET', KEYS[2], ARGV[1], ARGV[2])
local ttl = tonumber(ARGV[3]) or 0
if ttl > 0 then
  redis.call('EXPIRE', KEYS[2], ttl)
end
local rl = redis.call('HGET', KEYS[1], 'retries_left')
if rl == false or tonumber(rl) == nil or tonumber(rl) <= 0 then
  redis.call('HSET', KEYS[1], 'status', 'failed')
  return 'terminal'
end
local remaining = tonumber(rl) - 1
redis.call('HSET', KEYS[1], 'retries_left', remaining)
return 'retried:' .. tostring(remaining)
"""


def job_hash_key(job_id: str) -> str:
    return Job.key_for(job_id)


def failure_ledger_key(job_id: str) -> str:
    """Key of the per-job hash recording accounted failure attempts."""
    return f'{Job.redis_job_namespace_prefix}{job_id}{LEDGER_SUFFIX}'


def bump_attempt(connection: Redis, job_id: str) -> int:
    """Advance the job's execution attempt ordinal atomically.

    Called when a worker starts an actual execution.  Returns the new ordinal
    (1 for the first execution).
    """
    return int(connection.hincrby(job_hash_key(job_id), ATTEMPT_FIELD, 1))


def get_attempt(connection: Redis, job_id: str) -> int:
    value = connection.hget(job_hash_key(job_id), ATTEMPT_FIELD)
    return int(value) if value else 0


@dataclass(frozen=True)
class FenceDecision:
    """Outcome of a fenced failure claim."""

    status: str
    attempt: int | None
    execution_id: str | None = None
    remaining_retries: int | None = None

    @property
    def allowed(self) -> bool:
        """True when the caller owns the failure accounting for this report."""
        return self.status in ('applied', 'legacy')

    @property
    def skipped(self) -> bool:
        return self.status in ('stale', 'duplicate')


def _run_script(connection: Redis, script: str, keys: list[str], args: list[Any]) -> str:
    return connection.eval(script, len(keys), *keys, *args)  # type: ignore[return-value]


def claim_failure_report(
    connection: Redis,
    job_id: str,
    attempt: int | None,
    execution_id: str | None = None,
    ledger_ttl: int = 0,
) -> FenceDecision:
    """Claim the failure slot for one execution attempt.

    The worker calls this before its failure transaction.  ``applied`` means
    the normal RQ failure/retry accounting must run; ``stale``/``duplicate``
    mean the report must not mutate the job's budget, status or registries.
    """
    attempt_arg = '' if attempt is None else str(int(attempt))
    token = execution_id or f'attempt-{attempt_arg or "unknown"}'
    raw = _run_script(
        connection,
        CLAIM_FAILURE_SCRIPT,
        [job_hash_key(job_id), failure_ledger_key(job_id)],
        [attempt_arg, token, int(ledger_ttl or 0)],
    )
    status = raw.decode() if isinstance(raw, bytes) else str(raw)
    return FenceDecision(status=status, attempt=attempt, execution_id=execution_id)


def apply_failure_report(
    connection: Redis,
    job_id: str,
    attempt: int | None,
    execution_id: str | None = None,
    ledger_ttl: int = 0,
) -> FenceDecision:
    """Atomically fence and account a failure ingress on one Redis side.

    Unlike :func:`claim_failure_report` this also performs the retry-budget
    transition and terminal status write, so migration relays and reconciliation
    can apply a late notification through a single atomic decision.  Queue and
    registry memberships are repaired afterwards by ``rq.cutover``.
    """
    attempt_arg = '' if attempt is None else str(int(attempt))
    token = execution_id or f'attempt-{attempt_arg or "unknown"}'
    raw = _run_script(
        connection,
        APPLY_FAILURE_SCRIPT,
        [job_hash_key(job_id), failure_ledger_key(job_id)],
        [attempt_arg, token, int(ledger_ttl or 0)],
    )
    text = raw.decode() if isinstance(raw, bytes) else str(raw)
    remaining = None
    status = text
    if text.startswith('retried:'):
        status = 'retried'
        remaining = int(text.split(':', 1)[1])
    return FenceDecision(status=status, attempt=attempt, execution_id=execution_id,
                         remaining_retries=remaining)


def recorded_attempts(connection: Redis, job_id: str) -> dict[int, str]:
    """Return the ledger contents ``{attempt_ordinal: execution_token}``."""
    data = connection.hgetall(failure_ledger_key(job_id))
    result: dict[int, str] = {}
    for key, value in data.items():
        try:
            result[int(key)] = value.decode() if isinstance(value, bytes) else str(value)
        except (TypeError, ValueError):
            continue
    return result
