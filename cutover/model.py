"""Shared naming, slot selection and identity for the T16 cutover drill.

The drill moves one group of feedback counter keys between two *independent*
Redis Clusters (the retired ``old`` generation and the replacement ``new``
generation). Every business request carries a globally unique request id; the
counter for a feedback is always the cardinality of that feedback's request-id
set, so pipeline replays, ASK/MOVED retries and cross-generation merges can
never double-count or regress it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Sequence

from redis.crc import key_slot

# Number of feedback counters in the migrated group.
FEEDBACK_COUNT = 8

# Requests seeded into the old ledger before the drill starts (historical
# feedback steps that already happened on the old cluster).
SEED_REQUESTS_PER_FEEDBACK = 120

# Commands packed into one ClusterPipeline batch per worker.
PIPELINE_BATCH = 48

# Hash tag candidates for the experiment group. The experiment-derived tag is
# tried first; the rest are deterministic fallbacks when its slot does not sit
# on the seed (index 0) node of both clusters.
TAG_CANDIDATES = ("t16cut", "cutover", "feedback", "migrate", "slotmove", "t16")

# Duration knobs (seconds); ``quick`` mode shrinks the timeline for smoke runs.
TIMING_FULL = {
    "baseline": 18.0,
    "old_reshard": 34.0,
    "switch_settle": 2.0,
    "merge": 6.0,
    "new_phase": 54.0,
    "rollback": 16.0,
    "finish": 8.0,
}
TIMING_QUICK = {
    "baseline": 8.0,
    "old_reshard": 12.0,
    "switch_settle": 1.0,
    "merge": 3.0,
    "new_phase": 16.0,
    "rollback": 8.0,
    "finish": 3.0,
}

STATE_DIRNAME = ".cutover-state"


def experiment_id() -> str:
    """LAB_EXPERIMENT in the laboratory fixture, else a local id."""
    return (
        os.environ.get("LAB_EXPERIMENT")
        or os.environ.get("CUTOVER_EXPERIMENT")
        or "local"
    )


def peer_index() -> int:
    return int(os.environ.get("LAB_PEER", os.environ.get("CUTOVER_PEER", "0")))


def peer_count() -> int:
    return int(os.environ.get("LAB_PEERS", os.environ.get("CUTOVER_PEERS", "1")))


def old_endpoint() -> tuple[str, int]:
    host = (
        os.environ.get("LAB_OLD_HOST")
        or os.environ.get("CUTOVER_OLD_HOST")
        or "127.0.0.1"
    )
    port = int(
        os.environ.get("LAB_OLD_PORT") or os.environ.get("CUTOVER_OLD_PORT") or "6379"
    )
    return host, port


def new_endpoint() -> tuple[str, int]:
    host = (
        os.environ.get("LAB_NEW_HOST")
        or os.environ.get("CUTOVER_NEW_HOST")
        or "127.0.0.1"
    )
    port = int(
        os.environ.get("LAB_NEW_PORT") or os.environ.get("CUTOVER_NEW_PORT") or "6379"
    )
    return host, port


def tag_for_experiment(experiment: str) -> str:
    """A hash tag that is unique per experiment but fixed within a run."""
    return f"{experiment}:t16"


def counter_key(tag: str, feedback: str) -> str:
    return f"cs:{{{tag}}}:cnt:{feedback}"


def requests_key(tag: str, feedback: str) -> str:
    return f"cs:{{{tag}}}:req:{feedback}"


def decoy_probe_key(tag: str) -> str:
    """A same-slot key owned by unrelated business data (sentinel value)."""
    return f"iso:{{{tag}}}:probe"


def decoy_hits_key(tag: str) -> str:
    """A same-slot counter owned by unrelated business data."""
    return f"iso:{{{tag}}}:hits"


def feedback_ids(count: int = FEEDBACK_COUNT) -> list[str]:
    return [f"fb-{index:03d}" for index in range(count)]


def request_id(experiment: str, peer: int, sequence: int) -> str:
    """Globally unique business request number across all peer containers."""
    return f"{experiment}:p{peer}:{sequence:08d}"


def seed_request_id(experiment: str, feedback: str, index: int) -> str:
    return f"SEED:{experiment}:{feedback}:{index:05d}"


def slot_of_tag(tag: str) -> int:
    return key_slot(f"x{{{tag}}}".encode())


def choose_tag(
    tag: str,
    old_owner_index: int,
    new_owner_index: int,
    old_slot_ranges: Sequence[tuple[int, int]],
    new_slot_ranges: Sequence[tuple[int, int]],
) -> bool:
    """True when the tag's slot sits on node ``*_owner_index`` of both clusters."""
    slot = slot_of_tag(tag)

    def in_range(ranges: Sequence[tuple[int, int]], index: int) -> bool:
        start, end = ranges[index]
        return start <= slot <= end

    return in_range(old_slot_ranges, old_owner_index) and in_range(
        new_slot_ranges, new_owner_index
    )


@dataclass(frozen=True)
class SlotLayout:
    tag: str
    slot: int
    old_nodes: tuple[tuple[str, int, str], ...]
    new_nodes: tuple[tuple[str, int, str], ...]
    old_ranges: tuple[tuple[int, int], ...]
    new_ranges: tuple[tuple[int, int], ...]
    old_owner: tuple[str, int, str]
    new_owner: tuple[str, int, str]

    def generation_endpoints(self, generation: str) -> set[tuple[str, int]]:
        nodes = self.old_nodes if generation == "old" else self.new_nodes
        return {(host, port) for host, port, _node_id in nodes}


def _decode(value):
    return value.decode() if isinstance(value, bytes) else value


def parse_cluster_slots(slots_reply: list):
    ranges: list[tuple[int, int]] = []
    nodes: list[tuple[str, int, str]] = []
    for section in slots_reply:
        start = int(section[0])
        end = int(section[1])
        master = section[2]
        host = _decode(master[0])
        port = int(master[1])
        node_id = _decode(master[2]) if len(master) > 2 else ""
        ranges.append((start, end))
        nodes.append((host, port, node_id))
    return ranges, tuple(nodes)


def select_layout(
    old_slots: list,
    new_slots: list,
    experiment: str,
    old_seed: tuple[str, int] | None = None,
    new_seed: tuple[str, int] | None = None,
) -> SlotLayout:
    """Pick a hash tag whose slot is owned by the seed node in both clusters.

    The seed is the ``LAB_OLD_HOST`` / ``LAB_NEW_HOST`` endpoint (the first
    node of each fixture cluster). Slot sections are matched to the seed by the
    advertised master address, so the result does not depend on reply order.
    """
    old_ranges, old_nodes = parse_cluster_slots(old_slots)
    new_ranges, new_nodes = parse_cluster_slots(new_slots)

    def seed_owner(ranges, nodes, seed):
        if seed is not None:
            for index, (host, port, _node_id) in enumerate(nodes):
                if (host, int(port)) == (seed[0], int(seed[1])):
                    return nodes[index], ranges[index]
        return nodes[0], ranges[0]

    old_owner, old_owner_range = seed_owner(old_ranges, old_nodes, old_seed)
    new_owner, new_owner_range = seed_owner(new_ranges, new_nodes, new_seed)

    def slot_in_range(slot: int, rng: tuple[int, int]) -> bool:
        return rng[0] <= slot <= rng[1]

    preferred = tag_for_experiment(experiment)
    candidates = [preferred, *TAG_CANDIDATES]
    seen: set[str] = set()
    chosen: str | None = None
    for tag in candidates:
        if tag in seen:
            continue
        seen.add(tag)
        slot = slot_of_tag(tag)
        if slot_in_range(slot, old_owner_range) and slot_in_range(
            slot, new_owner_range
        ):
            chosen = tag
            break
    if chosen is None:
        chosen = preferred
    slot = slot_of_tag(chosen)
    return SlotLayout(
        tag=chosen,
        slot=slot,
        old_nodes=old_nodes,
        new_nodes=new_nodes,
        old_ranges=tuple(old_ranges),
        new_ranges=tuple(new_ranges),
        old_owner=old_owner,
        new_owner=new_owner,
    )


def chunked(items: Sequence, size: int):
    for index in range(0, len(items), size):
        yield list(items[index : index + size])
