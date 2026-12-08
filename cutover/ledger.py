"""Idempotent feedback counters keyed by business request numbers.

The accounting invariant is deliberate:

* ``cs:{tag}:req:{fb}`` is a Redis SET of every accepted business request id
  for one feedback;
* ``cs:{tag}:cnt:{fb}`` is always ``SCARD`` of that set.

The write is one atomic Lua script (``SADD`` + ``SCARD`` + ``SET``). Replaying
the same request id after a pipeline retry, an ASK/MOVED resend or a connection
drop is a no-op for the count, so the counter can never step twice. Merging two
independent clusters is a union of request-id sets followed by recomputing the
counter, which is conflict-free and monotonic.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Sequence

from cutover import model

logger = logging.getLogger("cutover.ledger")

# KEYS[1] = request-id SET, KEYS[2] = counter STRING; ARGV[1] = request id.
# Returns the feedback's authoritative count after the idempotent apply.
APPLY_SCRIPT = """
local added = redis.call('SADD', KEYS[1], ARGV[1])
local total = redis.call('SCARD', KEYS[1])
redis.call('SET', KEYS[2], tostring(total))
return total
"""

# Merge many request ids from one generation's set into this target's set and
# recompute the counter. KEYS[1] = target req set, KEYS[2] = target counter;
# ARGV = request ids to union in.
MERGE_SCRIPT = """
for i = 1, #ARGV do
  redis.call('SADD', KEYS[1], ARGV[i])
end
local total = redis.call('SCARD', KEYS[1])
redis.call('SET', KEYS[2], tostring(total))
return total
"""

MERGE_CHUNK = 800
APPLY_MAX_OUTER_ROUNDS = 10
APPLY_RETRY_BACKOFF = 0.05


@dataclass
class BatchResult:
    requests: int = 0
    succeeded: int = 0
    failed_ids: list[str] = field(default_factory=list)
    outer_rounds: int = 0
    elapsed: float = 0.0


class IdempotentLedger:
    """Stateless helper over a redis-py cluster client."""

    def __init__(self, tag: str, feedbacks: Sequence[str] | None = None):
        self.tag = tag
        self.feedbacks = list(feedbacks or model.feedback_ids())

    def keys(self, feedback: str) -> tuple[str, str]:
        return model.requests_key(self.tag, feedback), model.counter_key(
            self.tag, feedback
        )

    def apply_batch(
        self,
        cluster,
        items: Sequence[tuple[str, str]],
        batch_size: int = model.PIPELINE_BATCH,
    ) -> BatchResult:
        """Apply ``(feedback, request_id)`` items through cluster pipelines.

        The library already retries ASK/MOVED/connection failures inside
        ``Pipeline.execute``. This outer loop re-batches any command whose
        result is still an exception (or whose reply is missing); because the
        apply script is idempotent, re-sending is safe. Returns the ids that
        could not be confirmed after all rounds - the caller counts those as
        business failures.
        """
        result = BatchResult(requests=len(items))
        pending = list(items)
        started = time.monotonic()
        round_index = 0
        while pending and round_index < APPLY_MAX_OUTER_ROUNDS:
            round_index += 1
            result.outer_rounds = round_index
            still_failed: list[tuple[str, str]] = []
            for chunk in model.chunked(pending, batch_size):
                pipe = cluster.pipeline()
                for feedback, request_id in chunk:
                    req_key, cnt_key = self.keys(feedback)
                    pipe.execute_command(
                        "EVAL",
                        APPLY_SCRIPT,
                        2,
                        req_key,
                        cnt_key,
                        request_id,
                    )
                try:
                    replies = pipe.execute(raise_on_error=False)
                except Exception as exc:  # noqa: BLE001 - recorded and retried
                    logger.warning(
                        "pipeline execute raised %s; re-batching", type(exc).__name__
                    )
                    still_failed.extend(chunk)
                    continue
                for (feedback, request_id), reply in zip(chunk, replies):
                    if isinstance(reply, Exception) or reply is None:
                        still_failed.append((feedback, request_id))
                    else:
                        result.succeeded += 1
            pending = still_failed
            if pending:
                time.sleep(min(0.2, APPLY_RETRY_BACKOFF * round_index))
        result.failed_ids = [request_id for _feedback, request_id in pending]
        result.elapsed = time.monotonic() - started
        return result

    def seed(self, cluster, experiment: str, per_feedback: int) -> None:
        """Seed deterministic historical request ids (idempotent)."""
        items: list[tuple[str, str]] = []
        for feedback in self.feedbacks:
            for index in range(per_feedback):
                items.append(
                    (feedback, model.seed_request_id(experiment, feedback, index))
                )
        # Seeding is bulk and tolerates retries; assert nothing is lost.
        batch = self.apply_batch(cluster, items, batch_size=128)
        if batch.failed_ids:
            raise RuntimeError(f"ledger seed failed for {len(batch.failed_ids)} ids")

    def merge_into(self, source, target) -> dict[str, int]:
        """Union every feedback's request set from ``source`` into ``target``.

        Both clients may point at independent clusters. The merge is
        idempotent and recomputes each counter as the union cardinality.
        Returns ``{feedback: merged_count_on_target}``.
        """
        merged: dict[str, int] = {}
        for feedback in self.feedbacks:
            req_key, cnt_key = self.keys(feedback)
            members = source.smembers(req_key)
            members = sorted(members)
            total = 0
            if not members:
                total = int(target.get(cnt_key) or 0)
                merged[feedback] = total
                continue
            for chunk in model.chunked(members, MERGE_CHUNK):
                total = target.execute_command(
                    "EVAL", MERGE_SCRIPT, 2, req_key, cnt_key, *chunk
                )
            merged[feedback] = int(total)
        return merged

    def read(self, cluster) -> dict[str, dict]:
        """Read the authoritative ledger view: count plus request-id members."""
        view: dict[str, dict] = {}
        for feedback in self.feedbacks:
            req_key, cnt_key = self.keys(feedback)
            count_raw = cluster.get(cnt_key)
            members = cluster.smembers(req_key)
            view[feedback] = {
                "count": int(count_raw) if count_raw is not None else 0,
                "members": set(members),
            }
        return view

    def sample_counts(self, cluster) -> dict[str, int]:
        return {
            feedback: int(cluster.get(self.keys(feedback)[1]) or 0)
            for feedback in self.feedbacks
        }
