"""Three-peer concurrent online cutover acceptance drill (SS-261208-T16).

Run inside the laboratory fixture with three peer containers:

    python3 .feedback/lab.py --peers 3 --seconds 240 -- \\
        python3 -m cutover.scenario

Each peer runs the same workload; LAB_PEER=0 additionally acts as controller:
it provisions the fault timeline (old-cluster slot moves with real ASK/MOVED,
a proxied new-node short disconnect, and a late stale MOVED naming an old
address), performs the generation merges and writes the verdict report.

Exit code is 0 only when every acceptance criterion holds.
"""

from __future__ import annotations

import argparse
import json
import logging
import random
import sys
import threading
import time
import traceback
from dataclasses import asdict, dataclass, field

import redis
from cutover import model
from cutover.board import (
    FAULT_LOG,
    IDS_SUFFIX,
    REPORT_FILE,
    REPORT_MD,
    SAMPLE_LOG,
    PhaseBoard,
    SlotRefreshCounter,
    attach_slot_counter,
    install_redirect_counter,
)
from cutover.fence import TopologyFence
from cutover.ledger import IdempotentLedger
from cutover.proxy import ProxyFleet, discover_source_ip
from cutover.reshard import ClusterResharder
from redis.backoff import ExponentialWithJitterBackoff
from redis.cluster import RedisCluster
from redis.retry import Retry

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("cutover.scenario")

FB_IDS = model.feedback_ids()
# Fault-window schedule offsets (seconds into the NEW phase) and parameters.
STALE_WINDOWS = [(4.0, 7.0, 16), (26.0, 7.0, 16)]
DROP_WINDOWS = [(11.0, 0.9), (30.0, 0.9), (45.0, 0.9)]
DECOY_OLD_HITS = 7
DECOY_NEW_HITS = 5
THROUGHPUT_MIN_RATIO = 0.80


@dataclass
class PeerStats:
    peer: int
    requests: int = 0
    batches: int = 0
    retried_batches: int = 0
    business_failures: int = 0
    phase_stats: dict[str, dict] = field(default_factory=dict)
    redirects: dict = field(default_factory=dict)
    fences: dict = field(default_factory=dict)
    error_samples: list[str] = field(default_factory=list)
    elapsed: float = 0.0

    def to_fragment(self) -> dict:
        return asdict(self)


def make_cluster(endpoint, *, guard=None, address_remap=None):
    host, port = endpoint
    return RedisCluster(
        host=host,
        port=port,
        decode_responses=True,
        protocol=2,
        socket_timeout=4.0,
        socket_connect_timeout=2.0,
        retry=Retry(
            backoff=ExponentialWithJitterBackoff(base=0.05, cap=0.4),
            retries=12,
        ),
        require_full_coverage=True,
        topology_refresh_min_interval=0.2,
        redirect_guard=guard,
        address_remap=address_remap,
    )


def raw_client(endpoint, timeout=8.0):
    host, port = endpoint
    return redis.Redis(
        host=host,
        port=port,
        decode_responses=True,
        protocol=2,
        socket_timeout=timeout,
        socket_connect_timeout=timeout,
    )


def cluster_slots(endpoint):
    client = raw_client(endpoint)
    try:
        return client.execute_command("CLUSTER", "SLOTS")
    finally:
        client.close()


def all_group_keys(tag: str) -> list[str]:
    keys: list[str] = []
    for fb in FB_IDS:
        keys.append(model.requests_key(tag, fb))
        keys.append(model.counter_key(tag, fb))
    keys.append(model.decoy_probe_key(tag))
    keys.append(model.decoy_hits_key(tag))
    return keys


# ---------------------------------------------------------------------------
# Controller setup (peer 0)
# ---------------------------------------------------------------------------


def controller_setup(board: PhaseBoard, exp: str, timing: dict) -> dict:
    old_ep = model.old_endpoint()
    new_ep = model.new_endpoint()
    old_slots = cluster_slots(old_ep)
    new_slots = cluster_slots(new_ep)
    layout = model.select_layout(
        old_slots, new_slots, exp, old_seed=old_ep, new_seed=new_ep
    )
    logger.info(
        "layout tag=%s slot=%s old_owner=%s new_owner=%s",
        layout.tag,
        layout.slot,
        layout.old_owner,
        layout.new_owner,
    )

    peer_ip = discover_source_ip(new_ep[0], new_ep[1])
    fleet = ProxyFleet(peer_ip, list(layout.new_nodes), base_port=16400)
    new_owner_ep = (layout.new_owner[0], int(layout.new_owner[1]))
    new_seed_proxy = fleet.remap[new_owner_ep]
    logger.info("proxy fleet at %s; new seed proxy %s", peer_ip, new_seed_proxy)

    fence_old = TopologyFence("old")
    fence_new = TopologyFence("new")
    old_client = make_cluster(old_ep, guard=fence_old.allow)
    fence_old.sync_from_nodes_manager(old_client.nodes_manager)
    new_client = make_cluster(
        new_seed_proxy,
        guard=fence_new.allow,
        address_remap=fleet.address_remap,
    )
    fence_new.sync_from_nodes_manager(new_client.nodes_manager)

    ledger = IdempotentLedger(layout.tag, FB_IDS)
    logger.info(
        "seeding old ledger with %s requests per feedback",
        model.SEED_REQUESTS_PER_FEEDBACK,
    )
    ledger.seed(old_client, exp, model.SEED_REQUESTS_PER_FEEDBACK)

    # Same-slot unrelated keys in BOTH independent clusters, with distinct
    # sentinel values and independently incremented counters. The increments
    # are issued over direct connections to each cluster's seed (the slot-S
    # owner) as "other business" traffic, never through the migration clients.
    old_client.set(model.decoy_probe_key(layout.tag), f"OLD-GENERATION:{exp}")
    new_client.set(model.decoy_probe_key(layout.tag), f"NEW-GENERATION:{exp}")
    old_client.set(model.decoy_hits_key(layout.tag), 1000)
    new_client.set(model.decoy_hits_key(layout.tag), 2000)
    old_direct = raw_client(old_ep)
    new_direct = raw_client(new_ep)
    try:
        for _ in range(DECOY_OLD_HITS):
            old_direct.incr(model.decoy_hits_key(layout.tag))
        for _ in range(DECOY_NEW_HITS):
            new_direct.incr(model.decoy_hits_key(layout.tag))
    finally:
        old_direct.close()
        new_direct.close()
    board.append_jsonl(
        FAULT_LOG,
        {
            "kind": "decoy_traffic",
            "ts": time.time(),
            "old_hits_added": DECOY_OLD_HITS,
            "new_hits_added": DECOY_NEW_HITS,
            "slot": layout.slot,
        },
    )

    # Initial catch-up migration of the seeded ledger old -> new.
    ledger.merge_into(old_client, new_client)

    topology = {
        "experiment": exp,
        "tag": layout.tag,
        "slot": layout.slot,
        "old_endpoint": list(old_ep),
        "new_endpoint": list(new_ep),
        "old_nodes": [list(n) for n in layout.old_nodes],
        "new_nodes": [list(n) for n in layout.new_nodes],
        "old_owner": list(layout.old_owner),
        "new_owner": list(layout.new_owner),
        "old_stale_redirect_addr": f"{layout.old_owner[0]}:{layout.old_owner[1]}",
        "timing": timing,
        "group_keys": all_group_keys(layout.tag),
    }
    board.write_json("topology.json", topology)
    board.write_json(
        "proxy.json",
        {
            "proxy_host": peer_ip,
            "remap": {f"{h}:{p}": [rh, rp] for (h, p), (rh, rp) in fleet.remap.items()},
            "new_seed_proxy": list(new_seed_proxy),
        },
    )
    board.append_jsonl(
        FAULT_LOG,
        {
            "kind": "setup",
            "ts": time.time(),
            "slot": layout.slot,
            "tag": layout.tag,
            "old_owner": topology["old_owner"],
            "new_owner": topology["new_owner"],
            "proxy_host": peer_ip,
        },
    )
    board.set_phase("baseline")
    board.set_ready({"peer": 0, "tag": layout.tag, "slot": layout.slot})

    return {
        "layout": layout,
        "fleet": fleet,
        "fence_old": fence_old,
        "fence_new": fence_new,
        "old_client": old_client,
        "new_client": new_client,
        "ledger": ledger,
        "timing": timing,
        "topology": topology,
    }


def worker_setup(board: PhaseBoard) -> dict:
    ready = board.wait_for_ready(timeout=180)
    topology = board.read_json("topology.json")
    proxy_info = board.read_json("proxy.json")
    if not topology or not proxy_info:
        raise RuntimeError("missing topology/proxy control files")
    layout = model.SlotLayout(
        tag=topology["tag"],
        slot=topology["slot"],
        old_nodes=tuple(tuple(n) for n in topology["old_nodes"]),
        new_nodes=tuple(tuple(n) for n in topology["new_nodes"]),
        old_ranges=(),
        new_ranges=(),
        old_owner=tuple(topology["old_owner"]),
        new_owner=tuple(topology["new_owner"]),
    )
    remap_raw = proxy_info["remap"]

    def _parse_endpoint(key: str) -> tuple[str, int]:
        host, port = key.rsplit(":", 1)
        return host, int(port)

    remap = {
        _parse_endpoint(key): (value[0], int(value[1]))
        for key, value in remap_raw.items()
    }

    def address_remap(endpoint):
        host, port = endpoint
        return remap.get((host, int(port)), (host, int(port)))

    fence_old = TopologyFence("old")
    fence_new = TopologyFence("new")
    old_client = make_cluster(tuple(topology["old_endpoint"]), guard=fence_old.allow)
    fence_old.sync_from_nodes_manager(old_client.nodes_manager)
    new_seed_proxy = tuple(proxy_info["new_seed_proxy"])
    new_client = make_cluster(
        new_seed_proxy, guard=fence_new.allow, address_remap=address_remap
    )
    fence_new.sync_from_nodes_manager(new_client.nodes_manager)
    ledger = IdempotentLedger(layout.tag, FB_IDS)
    timing = topology["timing"]
    return {
        "layout": layout,
        "fleet": None,
        "fence_old": fence_old,
        "fence_new": fence_new,
        "old_client": old_client,
        "new_client": new_client,
        "ledger": ledger,
        "timing": timing,
        "topology": topology,
        "ready": ready,
    }


# ---------------------------------------------------------------------------
# Workload
# ---------------------------------------------------------------------------


class Worker:
    def __init__(
        self,
        peer: int,
        board: PhaseBoard,
        setup: dict,
        counter,
        rate_per_peer: int,
        slot_counter: SlotRefreshCounter | None = None,
    ):
        self.peer = peer
        self.board = board
        self.setup = setup
        self.counter = counter
        self.slot_counter = slot_counter or SlotRefreshCounter()
        attach_slot_counter(setup["old_client"], self.slot_counter)
        attach_slot_counter(setup["new_client"], self.slot_counter)
        self.rate = rate_per_peer
        self.stats = PeerStats(peer=peer, redirects=counter.snapshot())
        self.ids_by_fb: dict[str, list[str]] = {fb: [] for fb in FB_IDS}
        self.rng = random.Random(0x516 + peer)
        self.seq = 0
        self._phase_entered = time.monotonic()
        self._current_phase = None

    def _note_phase(self, phase: str) -> None:
        if phase == self._current_phase:
            return
        now = time.monotonic()
        self._close_phase(now)
        self._current_phase = phase
        self._phase_entered = now
        self.stats.phase_stats.setdefault(phase, {"requests": 0, "wall": 0.0})

    def _close_phase(self, now: float | None = None) -> None:
        if self._current_phase is None:
            return
        now = now if now is not None else time.monotonic()
        bucket = self.stats.phase_stats.setdefault(
            self._current_phase, {"requests": 0, "wall": 0.0}
        )
        bucket["wall"] += max(0.0, now - self._phase_entered)

    def _active_client(self, phase: str):
        if phase in ("new", "switch_old"):
            return self.setup["new_client"]
        return self.setup["old_client"]

    def run(self, hard_deadline: float) -> PeerStats:
        batch_interval = model.PIPELINE_BATCH / max(1, self.rate)
        start = time.monotonic()
        while time.monotonic() < hard_deadline:
            phase = self.board.current_phase()
            if phase == "done":
                break
            if phase in ("init", ""):
                time.sleep(0.02)
                continue
            self._note_phase(phase)
            client = self._active_client(phase)
            items = []
            for _ in range(model.PIPELINE_BATCH):
                feedback = FB_IDS[self.seq % len(FB_IDS)]
                rid = model.request_id(self.board.experiment, self.peer, self.seq)
                self.seq += 1
                items.append((feedback, rid))
            batch_started = time.monotonic()
            try:
                result = self.setup["ledger"].apply_batch(client, items)
            except Exception as exc:  # noqa: BLE001
                self.stats.business_failures += len(items)
                if len(self.stats.error_samples) < 20:
                    self.stats.error_samples.append(
                        f"batch exception: {type(exc).__name__}: {exc}"
                    )
                time.sleep(0.1)
                continue
            self.stats.batches += 1
            self.stats.requests += len(items)
            if result.outer_rounds > 1:
                self.stats.retried_batches += 1
            failed = set(result.failed_ids)
            for feedback, rid in items:
                if rid not in failed:
                    self.ids_by_fb[feedback].append(rid)
                else:
                    self.stats.business_failures += 1
                    if len(self.stats.error_samples) < 20:
                        self.stats.error_samples.append(f"unresolved {rid}")
            bucket = self.stats.phase_stats[phase]
            bucket["requests"] += len(items)
            elapsed = time.monotonic() - batch_started
            sleep_for = batch_interval - elapsed
            if sleep_for > 0:
                time.sleep(sleep_for)
        self._close_phase()
        self.stats.elapsed = time.monotonic() - start
        self.stats.redirects = self.counter.snapshot()
        self.stats.redirects.update(self.slot_counter.snapshot())
        self.stats.fences = {
            "old": self.setup["fence_old"].snapshot(),
            "new": self.setup["fence_new"].snapshot(),
        }
        return self.stats


# ---------------------------------------------------------------------------
# Controller timeline (peer 0)
# ---------------------------------------------------------------------------


def _fault_record(board: PhaseBoard, record: dict) -> None:
    board.append_jsonl(FAULT_LOG, record)


def run_controller(board: PhaseBoard, setup: dict, stop_event: threading.Event) -> None:
    timing = setup["timing"]
    layout = setup["layout"]
    fleet: ProxyFleet = setup["fleet"]
    ledger: IdempotentLedger = setup["ledger"]
    old_client = setup["old_client"]
    new_client = setup["new_client"]
    slot = layout.slot
    keys = setup["topology"]["group_keys"]

    def sleep(seconds: float) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end and not stop_event.is_set():
            time.sleep(0.05)

    # Sample both generations' counters for the whole timeline so the
    # no-regression check covers baseline, reshards, both merges and rollback.
    sampler_stop = threading.Event()

    def sample_loop() -> None:
        while not sampler_stop.is_set():
            try:
                row = {
                    "ts": time.time(),
                    "phase": board.current_phase(),
                    "old": ledger.sample_counts(old_client),
                    "new": ledger.sample_counts(new_client),
                }
                board.append_jsonl(SAMPLE_LOG, row)
            except Exception as exc:  # noqa: BLE001
                logger.debug("sample failed: %s", exc)
            sampler_stop.wait(1.0)

    sampler_thread = threading.Thread(target=sample_loop, name="sampler", daemon=True)
    sampler_thread.start()

    try:
        # ---- Baseline (healthy old cluster, no faults) -------------------
        logger.info("phase baseline %.1fs", timing["baseline"])
        sleep(timing["baseline"])

        # ---- Old cluster reshaping: real ASK/MOVED alternation -----------
        board.set_phase("old_reshard")
        logger.info("phase old_reshard %.1fs slot=%s", timing["old_reshard"], slot)
        resharder = ClusterResharder(
            "old",
            layout.old_nodes,
            slot,
            keys,
            record=lambda event: _fault_record(board, event),
        )
        reshard_thread = threading.Thread(
            target=resharder.run,
            args=(timing["old_reshard"],),
            name="reshard-old",
            daemon=True,
        )
        reshard_thread.start()
        sleep(timing["old_reshard"])
        resharder.stop()
        reshard_thread.join(timeout=15)
        _fault_record(
            board, {"kind": "reshard_stats", **resharder.stats(), "ts": time.time()}
        )

        # ---- Switch OLD -> NEW: settle topology and union-merge ledger ----
        board.set_phase("switch_new")
        sleep(timing["switch_settle"])
        with __import__("contextlib").suppress(Exception):
            old_client.nodes_manager.initialize()
        merged_old_to_new = ledger.merge_into(old_client, new_client)
        _fault_record(
            board,
            {
                "kind": "merge",
                "direction": "old->new",
                "counts": merged_old_to_new,
                "ts": time.time(),
            },
        )
        board.set_phase("new")
        logger.info("phase new %.1fs with proxy faults", timing["new_phase"])

        # ---- NEW phase: stale old-address redirects + target short drops --
        new_owner_proxy = fleet.proxy_for_slot_owner(layout.new_owner)
        stale_addr = setup["topology"]["old_stale_redirect_addr"]
        phase_started = time.monotonic()
        stale_done: set[int] = set()
        drop_done: set[int] = set()

        while (
            time.monotonic() - phase_started < timing["new_phase"]
            and not stop_event.is_set()
        ):
            offset = time.monotonic() - phase_started
            for index, (at, seconds, budget) in enumerate(STALE_WINDOWS):
                if index not in stale_done and offset >= at:
                    stale_done.add(index)
                    new_owner_proxy.control.begin_stale(
                        seconds, slot, stale_addr, budget
                    )
                    _fault_record(
                        board,
                        {
                            "kind": "stale_redirect_window",
                            "at": at,
                            "seconds": seconds,
                            "slot": slot,
                            "addr": stale_addr,
                            "budget": budget,
                            "ts": time.time(),
                        },
                    )
            for index, (at, seconds) in enumerate(DROP_WINDOWS):
                if index not in drop_done and offset >= at:
                    drop_done.add(index)
                    new_owner_proxy.control.set_drop(seconds)
                    new_owner_proxy.close_active_tunnels()
                    _fault_record(
                        board,
                        {
                            "kind": "target_drop",
                            "at": at,
                            "seconds": seconds,
                            "proxy": new_owner_proxy.name,
                            "ts": time.time(),
                        },
                    )
            time.sleep(0.05)
        try:
            _fault_record(
                board, {"kind": "proxy_stats_new", **fleet.stats(), "ts": time.time()}
            )
            _fault_record(
                board,
                {
                    "kind": "fence_new",
                    "snapshot": setup["fence_new"].snapshot(),
                    "ts": time.time(),
                },
            )
        except Exception:  # noqa: BLE001 - evidence logging must not abort the timeline
            logger.exception("failed to record proxy/fence stats")

        # ---- Hot rollback NEW -> OLD -------------------------------------
        board.set_phase("switch_old")
        sleep(timing["switch_settle"])
        with __import__("contextlib").suppress(Exception):
            new_client.nodes_manager.initialize()
        merged_new_to_old = ledger.merge_into(new_client, old_client)
        _fault_record(
            board,
            {
                "kind": "merge",
                "direction": "new->old",
                "counts": merged_new_to_old,
                "ts": time.time(),
            },
        )
        board.set_phase("old")
        logger.info("phase rollback old %.1fs", timing["rollback"])
        try:
            current_owner_node = old_client.nodes_manager.get_node_from_slot(slot)
            rollback_start = next(
                (
                    index
                    for index, (host, port, _node_id) in enumerate(layout.old_nodes)
                    if host == current_owner_node.host
                    and int(port) == current_owner_node.port
                ),
                0,
            )
        except Exception:  # noqa: BLE001
            rollback_start = 0
        rollback_reshard = ClusterResharder(
            "old-rollback",
            layout.old_nodes,
            slot,
            keys,
            record=lambda event: _fault_record(board, event),
            start_index=rollback_start,
        )
        rollback_thread = threading.Thread(
            target=rollback_reshard.run,
            args=(timing["rollback"],),
            name="reshard-rollback",
            daemon=True,
        )
        rollback_thread.start()
        sleep(timing["rollback"])
        rollback_reshard.stop()
        rollback_thread.join(timeout=15)
        _fault_record(
            board,
            {
                "kind": "reshard_stats",
                "rollback": True,
                **rollback_reshard.stats(),
                "ts": time.time(),
            },
        )

        board.set_phase("done")
        sleep(timing["finish"])
    except Exception:  # noqa: BLE001
        logger.exception("controller timeline failed")
        board.append_jsonl(
            FAULT_LOG,
            {
                "kind": "controller_error",
                "trace": traceback.format_exc()[-4000:],
                "ts": time.time(),
            },
        )
        board.set_phase("done", controller_error=True)
    finally:
        sampler_stop.set()
        sampler_thread.join(timeout=5)
        stop_event.set()


# ---------------------------------------------------------------------------
# Verification and report (peer 0)
# ---------------------------------------------------------------------------


def aggregate_expected(board: PhaseBoard, peer_count: int) -> dict[str, set[str]]:
    expected: dict[str, set[str]] = {fb: set() for fb in FB_IDS}
    exp = board.experiment
    for fb in FB_IDS:
        for index in range(model.SEED_REQUESTS_PER_FEEDBACK):
            expected[fb].add(model.seed_request_id(exp, fb, index))
    for peer in range(peer_count):
        path = board.path(f"peer-{peer}{IDS_SUFFIX}")
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            expected[row["fb"]].add(row["rid"])
    return expected


def verify(
    board: PhaseBoard, setup: dict, fragments: list[dict], peer_count: int
) -> dict:
    layout = setup["layout"]
    ledger: IdempotentLedger = setup["ledger"]
    old_client = setup["old_client"]
    new_client = setup["new_client"]
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        logger.info("CHECK %s: %s %s", "PASS" if ok else "FAIL", name, detail)

    check(
        "all_peer_containers_reported",
        len(fragments) == peer_count,
        f"reported_peers={[f.get('peer') for f in fragments]} expected={peer_count}",
    )

    total_failures = sum(f.get("business_failures", 0) for f in fragments)
    total_requests = sum(f.get("requests", 0) for f in fragments)
    check(
        "zero_business_failures",
        total_failures == 0,
        f"business_failures={total_failures} requests={total_requests}",
    )

    redirects = {
        "ask_seen": sum(f.get("redirects", {}).get("ask_seen", 0) for f in fragments),
        "moved_seen": sum(
            f.get("redirects", {}).get("moved_seen", 0) for f in fragments
        ),
        "connection_errors": sum(
            f.get("redirects", {}).get("connection_errors", 0) for f in fragments
        ),
        "timeout_errors": sum(
            f.get("redirects", {}).get("timeout_errors", 0) for f in fragments
        ),
    }
    check(
        "slot_moving_ask_moved_observed",
        redirects["ask_seen"] > 0 and redirects["moved_seen"] > 0,
        json.dumps(redirects),
    )

    fence_new_snap = setup["fence_new"].snapshot()
    fence_old_snap = setup["fence_old"].snapshot()
    # Proxy injections are global (the peer-0 fleet fronts all peer
    # containers); fence rejections happen in each peer process, so aggregate
    # the per-peer fence snapshots carried by the fragments.
    injected = setup["fleet"].injected_total if setup["fleet"] else 0
    rejected_new_total = sum(
        frag.get("fences", {}).get("new", {}).get("reject_count", 0)
        for frag in fragments
    )
    accepted_new_total = sum(
        frag.get("fences", {}).get("new", {}).get("accept_count", 0)
        for frag in fragments
    )
    check(
        "stale_old_redirect_fenced",
        injected > 0 and rejected_new_total >= injected,
        f"proxy_injected={injected} fence_rejected_total={rejected_new_total} "
        f"(peer0_rejects={fence_new_snap['reject_count']}, accepted={accepted_new_total})",
    )

    # The NEW client's slot map must never name an OLD-cluster endpoint.
    old_endpoints = layout.generation_endpoints("old")
    polluted = []
    with new_client.nodes_manager._lock:
        for slot_id, nodes in new_client.nodes_manager.slots_cache.items():
            for node in nodes:
                if (node.host, node.port) in old_endpoints:
                    polluted.append((slot_id, node.name))
    check("new_topology_not_polluted_by_old", not polluted, f"polluted={polluted[:5]}")

    # Target connection short drops produced client-visible connection errors.
    check(
        "target_connection_drops_observed",
        redirects["connection_errors"] + redirects["timeout_errors"] > 0,
        json.dumps(redirects),
    )

    # Same-slot unrelated keys stay independent per cluster.
    old_probe = old_client.get(model.decoy_probe_key(layout.tag))
    new_probe = new_client.get(model.decoy_probe_key(layout.tag))
    old_hits = int(old_client.get(model.decoy_hits_key(layout.tag)) or 0)
    new_hits = int(new_client.get(model.decoy_hits_key(layout.tag)) or 0)
    check(
        "decoy_same_slot_isolation",
        old_probe == f"OLD-GENERATION:{board.experiment}"
        and new_probe == f"NEW-GENERATION:{board.experiment}"
        and old_hits == 1000 + DECOY_OLD_HITS
        and new_hits == 2000 + DECOY_NEW_HITS,
        f"old=({old_probe},{old_hits}) new=({new_probe},{new_hits})",
    )

    # Final bidirectional union merge so both generations hold the full ledger.
    merge_old_to_new = ledger.merge_into(old_client, new_client)
    merge_new_to_old = ledger.merge_into(new_client, old_client)

    expected = aggregate_expected(board, peer_count)
    old_view = ledger.read(old_client)
    new_view = ledger.read(new_client)
    mismatches = []
    for fb in FB_IDS:
        want = expected[fb]
        old_members = old_view[fb]["members"]
        new_members = new_view[fb]["members"]
        if old_view[fb]["count"] != len(want) or old_members != want:
            missing_old = len(want - old_members)
            extra_old = len(old_members - want)
            mismatches.append(
                f"{fb}:old count={old_view[fb]['count']} want={len(want)} missing={missing_old} extra={extra_old}"
            )
        if new_view[fb]["count"] != len(want) or new_members != want:
            missing_new = len(want - new_members)
            extra_new = len(new_members - want)
            mismatches.append(
                f"{fb}:new count={new_view[fb]['count']} want={len(want)} missing={missing_new} extra={extra_new}"
            )
    check(
        "counts_match_business_request_ids", not mismatches, "; ".join(mismatches[:8])
    )

    # No counter regression in the sampled active timelines (both clusters'
    # counters are union-maintained and only move up).
    samples = board.read_jsonl(SAMPLE_LOG)
    regressions = []
    for generation in ("old", "new"):
        last: dict[str, int] = {}
        for row in samples:
            counts = row.get(generation, {})
            for fb, value in counts.items():
                value = int(value)
                if fb in last and value < last[fb]:
                    regressions.append(f"{generation}:{fb} {last[fb]}->{value}")
                last[fb] = value
    check(
        "no_counter_regression_after_rollback",
        not regressions,
        f"regressions={regressions[:5]} samples={len(samples)}",
    )

    # Throughput: fault-active window vs the healthy baseline, same generator.
    baseline_req = baseline_wall = 0.0
    cutover_req = cutover_wall = 0.0
    fault_phases = {"old_reshard", "switch_new", "new", "switch_old", "old"}
    for frag in fragments:
        for phase, bucket in frag.get("phase_stats", {}).items():
            req = bucket.get("requests", 0)
            wall = max(bucket.get("wall", 0.0), 1e-6)
            if phase == "baseline":
                baseline_req += req
                baseline_wall += wall
            elif phase in fault_phases:
                cutover_req += req
                cutover_wall += wall
    baseline_rps = baseline_req / max(baseline_wall, 1e-6)
    cutover_rps = cutover_req / max(cutover_wall, 1e-6)
    ratio = cutover_rps / baseline_rps if baseline_rps > 0 else 0.0
    check(
        "pipeline_throughput_at_least_80pct",
        ratio >= THROUGHPUT_MIN_RATIO,
        f"baseline_rps={baseline_rps:.1f} cutover_rps={cutover_rps:.1f} ratio={ratio:.3f}",
    )

    report = {
        "experiment": board.experiment,
        "tag": layout.tag,
        "slot": layout.slot,
        "peer_count": peer_count,
        "passed": all(c["pass"] for c in checks),
        "checks": checks,
        "throughput": {
            "baseline_requests": baseline_req,
            "baseline_seconds": round(baseline_wall, 3),
            "baseline_rps": round(baseline_rps, 2),
            "cutover_requests": cutover_req,
            "cutover_seconds": round(cutover_wall, 3),
            "cutover_rps": round(cutover_rps, 2),
            "ratio": round(ratio, 4),
            "threshold": THROUGHPUT_MIN_RATIO,
        },
        "totals": {"requests": total_requests, "business_failures": total_failures},
        "redirects": redirects,
        "fence_totals": {
            "new_rejected": rejected_new_total,
            "new_accepted": accepted_new_total,
            "proxy_injected": injected,
        },
        "fences": {"old": fence_old_snap, "new": fence_new_snap},
        "proxy": setup["fleet"].stats() if setup["fleet"] else None,
        "merges": {"old_to_new": merge_old_to_new, "new_to_old": merge_new_to_old},
        "fragments": fragments,
        "sample_count": len(samples),
    }
    board.write_json(REPORT_FILE, report)
    write_markdown(board, report)
    return report


def write_markdown(board: PhaseBoard, report: dict) -> None:
    lines = [
        f"# T16 cutover drill report — {report['experiment']}",
        "",
        f"**Verdict: {'PASS' if report['passed'] else 'FAIL'}**  "
        f"tag `{report['tag']}` slot `{report['slot']}` peers `{report['peer_count']}`",
        "",
        "## Criteria",
    ]
    for check in report["checks"]:
        lines.append(
            f"- [{'x' if check['pass'] else ' '}] **{check['name']}** — {check['detail']}"
        )
    tp = report["throughput"]
    lines += [
        "",
        "## Throughput",
        f"- baseline: {tp['baseline_rps']} req/s ({tp['baseline_requests']} requests / {tp['baseline_seconds']}s)",
        f"- cutover window: {tp['cutover_rps']} req/s ({tp['cutover_requests']} requests / {tp['cutover_seconds']}s)",
        f"- ratio: {tp['ratio']:.3f} (threshold {tp['threshold']})",
        "",
        "## Redirect evidence",
        f"- ASK seen: {report['redirects']['ask_seen']}, MOVED seen: {report['redirects']['moved_seen']}, "
        f"connection errors: {report['redirects']['connection_errors']}, timeouts: {report['redirects']['timeout_errors']}",
        f"- new-generation fence rejected {report['fences']['new']['reject_count']} foreign redirects "
        f"(accepted {report['fences']['new']['accept_count']})",
        "",
        "## Per-peer fragments",
    ]
    for frag in report["fragments"]:
        lines.append(
            f"- peer {frag['peer']}: requests={frag['requests']} batches={frag['batches']} "
            f"retried_batches={frag['retried_batches']} failures={frag['business_failures']} "
            f"ask={frag['redirects'].get('ask_seen')} moved={frag['redirects'].get('moved_seen')}"
        )
    board.path(REPORT_MD).write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="T16 Redis Cluster cutover drill")
    parser.add_argument(
        "--quick", action="store_true", help="short timeline for smoke runs"
    )
    parser.add_argument("--rate-per-peer", type=int, default=600)
    parser.add_argument(
        "--no-controller", action="store_true", help="worker only (testing)"
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    exp = model.experiment_id()
    peer = model.peer_index()
    peers = model.peer_count()
    timing = dict(model.TIMING_QUICK if args.quick else model.TIMING_FULL)
    board = PhaseBoard(exp)
    counter = install_redirect_counter()
    slot_counter = SlotRefreshCounter()
    logger.info(
        "cutover scenario start exp=%s peer=%s/%s quick=%s",
        exp,
        peer,
        peers,
        args.quick,
    )

    controller_thread = None
    stop_event = threading.Event()
    try:
        if peer == 0 and not args.no_controller:
            setup = controller_setup(board, exp, timing)
            controller_thread = threading.Thread(
                target=run_controller,
                args=(board, setup, stop_event),
                name="controller",
                daemon=True,
            )
            controller_thread.start()
        else:
            setup = worker_setup(board)

        # Hard deadline for the workload loop: timeline + generous margin.
        total_timeline = sum(timing.values())
        hard_deadline = time.monotonic() + total_timeline + 120
        worker = Worker(peer, board, setup, counter, args.rate_per_peer, slot_counter)
        stats = worker.run(hard_deadline)
        board.write_fragment(peer, stats.to_fragment())
        board.write_ids(peer, worker.ids_by_fb)
        logger.info(
            "peer %s done: requests=%s failures=%s phases=%s",
            peer,
            stats.requests,
            stats.business_failures,
            {k: v["requests"] for k, v in stats.phase_stats.items()},
        )

        if peer == 0 and not args.no_controller:
            if controller_thread is not None:
                controller_thread.join(timeout=30)
            fragments = board.read_fragments(peers, timeout=90)
            if len(fragments) < peers:
                logger.error(
                    "missing peer fragments: got %s of %s", len(fragments), peers
                )
            report = verify(board, setup, fragments or [stats.to_fragment()], peers)
            print("\n" + board.path(REPORT_MD).read_text(encoding="utf-8"))
            print(
                f"CUTOVER_DRILL_RESULT={'PASS' if report['passed'] else 'FAIL'} "
                f"report={board.path(REPORT_FILE)}"
            )
            return 0 if report["passed"] else 1
        print(
            f"peer {peer} finished requests={stats.requests} failures={stats.business_failures}"
        )
        return 0 if stats.business_failures == 0 else 2
    except Exception:  # noqa: BLE001
        logger.exception("scenario fatal error")
        traceback.print_exc()
        if peer == 0:
            board.append_jsonl(
                FAULT_LOG,
                {
                    "kind": "fatal",
                    "trace": traceback.format_exc()[-4000:],
                    "ts": time.time(),
                },
            )
        return 3


if __name__ == "__main__":
    sys.exit(main())
