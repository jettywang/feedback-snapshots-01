"""Live Redis Streams cutover lab: old Redis -> independent new Redis.

Two real Redis instances are provided by the lab fixture (LAB_OLD_* and
LAB_NEW_*).  A continuous producer keeps writing while consumption is handed
over.  Cross-instance business idempotency guarantees that every business item
has exactly one verifiable result even when both sides touch the same stream
ID, and both instances can independently explain who owns each ID.

Run with two peers (see run.sh): peer 0 is the producer, peer 1 owns the
consumers, the cutover, the reaper and the final audit.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import Counter
from pathlib import Path

from redis import Redis

GROUP = "billing"
OLD_CONSUMER = "old-worker"
NEW_CONSUMER = "new-worker"
REAPER_CONSUMER = "cutover-reaper"

MAIN_STREAM = "cutlab:stream"
BUGGY_STREAM = "cutlab:buggy:stream"
BENCH_STREAM = "cutlab:bench:stream"

OUT_DIR = Path("/work/stream_cutover_lab/out")
MANIFEST_PATH = OUT_DIR / "manifest.json"

# Main-demo keys.
SIGNAL_START = "cutlab:signal:start"
SIGNAL_STOP = "cutlab:signal:stop"
SIGNAL_CUTOVER = "cutlab:signal:cutover"
# The cross-instance idempotency ledger is the surviving-side authority and
# lives on the new Redis; each instance additionally keeps its OWN local
# ownership ledger so the same stream ID is explainable independently.
DEDUP_KEY = "cutlab:dedup"
EFFECT_KEY = "cutlab:effect"
LOCAL_LEDGER_KEY = "cutlab:local:ledger"
LAT_KEY = "cutlab:latency"

# Buggy (no idempotency) baseline keys: each instance keeps its own effect
# store, exactly like two independent consumers with no shared dedup.
BUGGY_EFFECT_OLD = "cutlab:buggy:effect:old"
BUGGY_EFFECT_NEW = "cutlab:buggy:effect:new"

# Latency benchmark keys.
BENCH_DEDUP = "cutlab:bench:dedup"
BENCH_LAT = "cutlab:bench:lat"

DEMO_TTL = 6 * 3600

EFFECT_LUA = """
local owner = ARGV[1]
local side = ARGV[2]
local sid = ARGV[3]
local won = redis.call('HSETNX', KEYS[1], ARGV[4], ARGV[5])
if won == 1 then
  local seq = redis.call('INCR', KEYS[3])
  local rec = cjson.encode({owner=owner, side=side, sid=sid, seq=seq,
                            status='executed', ts=ARGV[6]})
  redis.call('HSET', KEYS[2], ARGV[4], rec)
  return {1, seq}
end
local prev = redis.call('HGET', KEYS[2], ARGV[4])
return {0, prev}
"""

_log_lock = threading.Lock()


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    with _log_lock:
        print(line, flush=True)


def make_redis(prefix: str) -> Redis:
    host = os.environ[f"{prefix}_HOST"]
    port = int(os.environ[f"{prefix}_PORT"])
    return Redis(
        host=host,
        port=port,
        password=os.environ["LAB_PASSWORD"],
        decode_responses=True,
    )


def ensure_group(r: Redis, stream: str, group: str) -> None:
    r.xgroup_create(stream, group, id="0", mkstream=True)


def pending_snapshot(r: Redis, stream: str, group: str) -> dict:
    info = r.xinfo_groups(stream)
    ginfo = next(g for g in info if g["name"] == group)
    summary = r.xpending(stream, group)
    rows = r.xpending_range(stream, group, "-", "+", 1000)
    by_consumer = Counter(row["consumer"] for row in rows)
    return {
        "group_pending": ginfo["pending"],
        "group_lag": ginfo["lag"],
        "min_id": summary["min"],
        "max_id": summary["max"],
        "by_consumer": dict(by_consumer),
        "detail": [
            {
                "sid": row["message_id"],
                "consumer": row["consumer"],
                "idle_ms": row["time_since_delivered"],
                "deliveries": row["times_delivered"],
            }
            for row in rows
        ],
    }


class Idempotency:
    """Idempotency ledger living on the surviving (new) Redis.

    Both instances' consumers compete for the same business key with HSETNX,
    so exactly one side executes the business effect; the other only records
    that the ID was seen and already owned.
    """

    def __init__(self, new: Redis):
        self.effect_script = new.register_script(EFFECT_LUA)

    def apply(
        self,
        new: Redis,
        biz_key: str,
        owner: str,
        side: str,
        sid: str,
        now_ms: int,
    ) -> tuple[bool, object]:
        winner = f"{side}:{owner}:{sid}"
        result = self.effect_script(
            keys=[DEDUP_KEY, EFFECT_KEY, "cutlab:effect:seq"],
            args=[owner, side, sid, biz_key, winner, str(now_ms)],
        )
        won = bool(int(result[0]))
        payload = result[1]
        if won:
            return True, int(payload)
        return False, payload


class Producer(threading.Thread):
    """Continuous writer.

    Dual-writes explicit, identical stream IDs to both Redis instances until
    the cutover flag, then writes only to the new Redis.  The same logical
    event therefore keeps the same stream ID on both sides during dual-write.
    """

    def __init__(
        self,
        old: Redis,
        new: Redis,
        stream: str,
        rate_hz: float,
        max_seconds: float,
        use_signals: bool = True,
        record_latency: bool = False,
        reaper_only_every: int | None = None,
    ):
        super().__init__(name="producer", daemon=True)
        self.old = old
        self.new = new
        self.stream = stream
        self.interval = 1.0 / rate_hz
        self.max_seconds = max_seconds
        self.use_signals = use_signals
        self.record_latency = record_latency
        self.reaper_only_every = reaper_only_every
        self.seq = 0
        self.dual_count = 0
        self.new_only_count = 0
        self.dual_ids: list[str] = []
        self.new_only_ids: list[str] = []
        self.reaper_only_ids: list[str] = []
        self.stop_at = time.monotonic() + max_seconds

    def _next_sid(self, now_ms: int) -> str:
        self.seq += 1
        return f"{now_ms}-{self.seq}"

    def _xadd_retry(self, client: Redis, stream: str, fields: dict,
                    sid: str) -> None:
        # Idempotent explicit-ID write: retrying after a transient error just
        # re-adds the same ID, and a duplicate ID is the only acceptable error.
        for attempt in range(5):
            try:
                client.xadd(stream, fields, id=sid)
                return
            except Exception as exc:
                if "ID" in str(exc) and "equal or smaller" in str(exc):
                    return
                if attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))

    def run(self) -> None:
        if self.use_signals:
            while not self.new.exists(SIGNAL_START):
                if time.monotonic() > self.stop_at:
                    return
                time.sleep(0.2)
        deadline = time.monotonic() + self.max_seconds
        while time.monotonic() < deadline:
            if self.use_signals and self.new.exists(SIGNAL_STOP):
                break
            cutover = (
                self.new.exists(SIGNAL_CUTOVER) if self.use_signals else False
            )
            now_ms = int(time.time() * 1000)
            sid = self._next_sid(now_ms)
            biz_key = f"item-{self.seq:06d}"
            fields = {"biz": biz_key, "ts": str(now_ms), "seq": str(self.seq)}
            reaper_only = (
                self.reaper_only_every is not None
                and not cutover
                and self.seq % self.reaper_only_every == 0
            )
            if reaper_only:
                # Simulates an ID the new side cannot reach (partition on the
                # new consumer): it stays unprocessed on both instances until
                # the cutover reaper claims it from the old stream.
                fields["route"] = "reaper-only"
                self.reaper_only_ids.append(sid)
            if not cutover:
                # Dual-write: identical explicit ID on both instances.
                # Write new first; if the old write ultimately fails, delete
                # the new copy so a dual-write ID never exists on one side only.
                self._xadd_retry(self.new, self.stream, fields, sid)
                try:
                    self._xadd_retry(self.old, self.stream, fields, sid)
                except Exception:
                    self.new.xdel(self.stream, sid)
                    raise
                self.dual_count += 1
                self.dual_ids.append(sid)
            else:
                self._xadd_retry(self.new, self.stream, fields, sid)
                self.new_only_count += 1
                self.new_only_ids.append(sid)
            if self.record_latency:
                self.new.hset(LAT_KEY, sid, str(now_ms))
            time.sleep(self.interval)
        log(
            f"producer stopped: dual={self.dual_count} "
            f"new-only={self.new_only_count} total={self.seq}"
        )


class Consumer(threading.Thread):
    """Stream consumer with explicit claim / business / ACK separation."""

    def __init__(
        self,
        client: Redis,
        side: str,
        name: str,
        stream: str,
        group: str,
        work_ms: float,
        stop_event: threading.Event,
        idem: Idempotency | None = None,
        crash_at: float | None = None,
        leave_in_flight_on_crash: bool = False,
        pause_after: float | None = None,
        pause_for: float = 0.0,
        latency_hash: str | None = None,
        buggy: bool = False,
    ):
        super().__init__(name=name, daemon=True)
        self.client = client
        self.side = side
        self.who = name
        self.stream = stream
        self.group = group
        self.work_ms = work_ms
        self.stop_event = stop_event
        self.idem = idem
        self.crash_at = crash_at
        self.leave_in_flight_on_crash = leave_in_flight_on_crash
        self.pause_after = pause_after
        self.pause_for = pause_for
        self.paused = False
        self.latency_hash = latency_hash
        self.buggy = buggy
        self.seen = 0
        self.executed = 0
        self.skipped = 0
        self.crashed = False
        self.orphaned_on_crash = 0
        self.latencies_ms: list[float] = []
        self.started_at = time.monotonic()

    def _record_latency(self, sid: str) -> None:
        if not self.latency_hash:
            return
        created = self.client.hget(self.latency_hash, sid)
        if created is None:
            return
        self.latencies_ms.append(time.time() * 1000.0 - float(created))

    def run(self) -> None:
        pause_done = False
        while not self.stop_event.is_set():
            if (
                not pause_done
                and self.pause_after is not None
                and time.monotonic() - self.started_at >= self.pause_after
            ):
                pause_done = True
                self.paused = True
                log(
                    f"{self.who} PAUSE {self.pause_for:.0f}s: unread entries "
                    "build up for the cutover reaper"
                )
                time.sleep(self.pause_for)
                self.paused = False
            try:
                reply = self.client.xreadgroup(
                    self.group,
                    self.who,
                    streams={self.stream: ">"},
                    count=10,
                    block=200,
                )
            except Exception as exc:  # pragma: no cover - lab diagnostics
                log(f"{self.who} read error: {exc!r}")
                time.sleep(0.2)
                continue
            if not reply:
                self._check_blackout()
                if self.crashed:
                    return
                continue
            for _stream, messages in reply:
                for sid, fields in messages:
                    if self._blackout_due():
                        # Simulate process loss after XREADGROUP delivery but
                        # before any business work or XACK: every remaining
                        # message in this batch stays in the consumer's PEL.
                        self.crashed = True
                        self.orphaned_on_crash += 1
                        self.seen += 1
                        continue
                    self.process_message(sid, fields)
            if self.crashed:
                log(
                    f"{self.who} BLACKOUT: leaves {self._pending_count()} "
                    f"in-flight entries (orphaned={self.orphaned_on_crash}) "
                    "un-ACKed in its PEL"
                )
                return

    def _blackout_due(self) -> bool:
        return (
            self.leave_in_flight_on_crash
            and not self.crashed
            and self.crash_at is not None
            and time.monotonic() - self.started_at >= self.crash_at
        )

    def _check_blackout(self) -> None:
        if self._blackout_due():
            self.crashed = True
            log(
                f"{self.who} BLACKOUT (idle): leaves "
                f"{self._pending_count()} entries un-ACKed in its PEL"
            )

    def _pending_count(self) -> int:
        try:
            return self.client.xpending(self.stream, self.group)["pending"]
        except Exception:
            return -1

    def process_message(self, sid: str, fields: dict) -> None:
        # 1) delivery (claim by the group) already happened via XREADGROUP.
        self.seen += 1
        biz_key = fields["biz"]
        if fields.get("route") == "reaper-only" and self.side == "new":
            # New side is partitioned for this ID: acknowledge its own copy so
            # the new group drains, but do NOT run the business effect.  The
            # old-side copy is recovered by the cutover reaper, which wins the
            # idempotency key and produces the unique result.
            time.sleep(self.work_ms / 1000.0)
            self.client.hset(
                LOCAL_LEDGER_KEY,
                sid,
                json.dumps(
                    {
                        "biz": biz_key,
                        "side": self.side,
                        "instance": self.side,
                        "owner": self.who,
                        "outcome": "deferred-to-reaper",
                    }
                ),
            )
            self.client.xack(self.stream, self.group, sid)
            self.skipped += 1
            return
        time.sleep(self.work_ms / 1000.0)  # 2) business work, deliberately slow
        # 3) idempotent business completion, then XACK.
        if self.buggy:
            effect_key = (
                BUGGY_EFFECT_OLD if self.side == "old" else BUGGY_EFFECT_NEW
            )
            self.client.hset(
                effect_key,
                biz_key,
                json.dumps({"side": self.side, "who": self.who, "sid": sid}),
            )
            self.executed += 1
        else:
            won, payload = self.idem.apply(
                self.client, biz_key, self.who, self.side, sid,
                int(time.time() * 1000),
            )
            if won:
                self.executed += 1
                outcome = "executed"
                detail = payload
            else:
                self.skipped += 1
                outcome = f"superseded-by:{payload}"
                detail = None
            # Local ownership ledger: written on THIS instance only, so each
            # Redis can independently explain what it did with the stream ID.
            self.client.hset(
                LOCAL_LEDGER_KEY,
                sid,
                json.dumps(
                    {
                        "biz": biz_key,
                        "side": self.side,
                        "instance": self.side,
                        "owner": self.who,
                        "outcome": outcome,
                        "effect_seq": detail,
                    }
                ),
            )
        # ACK is separate from business completion on purpose.
        self.client.xack(self.stream, self.group, sid)
        self._record_latency(sid)


class Reaper:
    """Drains the old group's PEL and any unread backlog after cutover."""

    def __init__(self, old: Redis, new: Redis, stream: str, idem: Idempotency):
        self.old = old
        self.new = new
        self.stream = stream
        self.idem = idem

    def drain(self) -> dict:
        stats = Counter()
        examples: list[dict] = []
        # First reclaim PEL entries whose original consumer is gone.
        while True:
            claimed = self.old.xautoclaim(
                self.stream, GROUP, REAPER_CONSUMER, 1000, "0", count=50
            )
            entries = claimed[1]
            if not entries:
                break
            for sid, fields in entries:
                self._process(sid, fields, stats, examples, reclaimed=True)
        # Then read anything that was never delivered to any consumer.
        # ">" yields only new, never-delivered entries for this group; the
        # already-reclaimed PEL entries are owned by us and stay invisible here.
        while True:
            reply = self.old.xreadgroup(
                GROUP,
                REAPER_CONSUMER,
                streams={self.stream: ">"},
                count=50,
                block=200,
            )
            if not reply or not reply[0][1]:
                break
            for _s, messages in reply:
                for sid, fields in messages:
                    self._process(sid, fields, stats, examples, reclaimed=False)
        return {"stats": dict(stats), "examples": examples}

    def _process(
        self,
        sid: str,
        fields: dict,
        stats: Counter,
        examples: list[dict],
        reclaimed: bool,
    ) -> None:
        biz_key = fields["biz"]
        won, payload = self.idem.apply(
            self.new,
            biz_key,
            REAPER_CONSUMER,
            "old",
            sid,
            int(time.time() * 1000),
        )
        if won:
            stats["reaper_executed"] += 1
            outcome = "executed"
        else:
            stats["reaper_superseded"] += 1
            outcome = f"superseded-by:{payload}"
        # Local ledger on the OLD instance: independent ownership evidence.
        self.old.hset(
            LOCAL_LEDGER_KEY,
            sid,
            json.dumps(
                {
                    "biz": biz_key,
                    "side": "old",
                    "instance": "old",
                    "owner": REAPER_CONSUMER,
                    "outcome": outcome,
                    "reclaimed": reclaimed,
                }
            ),
        )
        if len(examples) < 12:
            examples.append(
                {
                    "sid": sid,
                    "biz": biz_key,
                    "reclaimed": reclaimed,
                    "outcome": outcome,
                }
            )
        self.old.xack(self.stream, GROUP, sid)
        stats["acked"] += 1


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, round((pct / 100.0) * (len(ordered) - 1)))
    return ordered[idx]


def cleanup_main(old: Redis, new: Redis) -> None:
    for r in (old, new):
        r.delete(MAIN_STREAM)
        try:
            r.xgroup_destroy(MAIN_STREAM, GROUP)
        except Exception:
            pass
    new.delete(
        DEDUP_KEY, EFFECT_KEY, "cutlab:effect:seq",
        LOCAL_LEDGER_KEY, LAT_KEY,
        SIGNAL_START, SIGNAL_STOP, SIGNAL_CUTOVER,
    )
    old.delete(LOCAL_LEDGER_KEY, BUGGY_EFFECT_OLD)
    new.delete(BUGGY_EFFECT_NEW)


def write_manifest(new: Redis, producer: Producer) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    # Reconcile the counters against what is actually in the new stream so the
    # manifest cannot drift from the on-disk truth under a signal race.
    actual_new_ids = [sid for sid, _ in new.xrange(MAIN_STREAM, "-", "+")]
    dual_set = set(producer.dual_ids)
    actual_dual = [sid for sid in actual_new_ids if sid in dual_set]
    actual_new_only = [sid for sid in actual_new_ids if sid not in dual_set]
    manifest = {
        "stream": MAIN_STREAM,
        "group": GROUP,
        "dual_count": len(actual_dual),
        "new_only_count": len(actual_new_only),
        "total": len(actual_new_ids),
        "dual_last_sid": actual_dual[-1] if actual_dual else None,
        "reaper_only_ids": producer.reaper_only_ids,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2))
    log(f"manifest written: {manifest}")


def run_producer_peer() -> None:
    old = make_redis("LAB_OLD")
    new = make_redis("LAB_NEW")
    # Signal-driven lifecycle; the safety timeout only guards a dead orchestrator.
    producer = Producer(
        old, new, MAIN_STREAM, rate_hz=12, max_seconds=200, use_signals=True,
        reaper_only_every=25,
    )
    producer.start()
    producer.join()
    write_manifest(new, producer)


def run_buggy_baseline(old: Redis, new: Redis) -> dict:
    """Reproduce the original double-execution failure without idempotency."""
    stream = BUGGY_STREAM
    for r in (old, new):
        r.delete(stream)
        try:
            r.xgroup_destroy(stream, GROUP)
        except Exception:
            pass
        ensure_group(r, stream, GROUP)
    old.delete(BUGGY_EFFECT_OLD)
    new.delete(BUGGY_EFFECT_NEW)

    count = 40
    now_ms = int(time.time() * 1000)
    for i in range(1, count + 1):
        sid = f"{now_ms}-{i}"
        fields = {"biz": f"bug-{i:03d}", "ts": str(now_ms), "seq": str(i)}
        old.xadd(stream, fields, id=sid)
        new.xadd(stream, fields, id=sid)

    stop = threading.Event()
    old_c = Consumer(
        old, "old", "buggy-old", stream, GROUP, work_ms=5, stop_event=stop,
        buggy=True,
    )
    new_c = Consumer(
        new, "new", "buggy-new", stream, GROUP, work_ms=1, stop_event=stop,
        buggy=True,
    )
    old_c.start()
    new_c.start()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if old_c.seen + new_c.seen >= 2 * count:
            break
        time.sleep(0.2)
    stop.set()
    old_c.join(timeout=5)
    new_c.join(timeout=5)

    old_effects = old.hgetall(BUGGY_EFFECT_OLD)
    new_effects = new.hgetall(BUGGY_EFFECT_NEW)
    overlap = sorted(set(old_effects) & set(new_effects))
    report = {
        "items": count,
        "executed_by_old": len(old_effects),
        "executed_by_new": len(new_effects),
        "total_effects": len(old_effects) + len(new_effects),
        "duplicate_effects": len(overlap),
        "duplicated_biz_sample": overlap[:5],
    }
    log(
        "BUGGY baseline: "
        f"{report['executed_by_old']} old + {report['executed_by_new']} new "
        f"= {report['total_effects']} effects for {count} items; "
        f"{len(overlap)} items executed on BOTH sides"
    )
    return report


class _BenchPlainProducer(threading.Thread):
    """Writes only to the new Redis: the no-cutover reference path."""

    def __init__(self, new: Redis, stream: str, count: int, rate_hz: float,
                 lat_hash: str):
        super().__init__(name="bench-plain-producer", daemon=True)
        self.new = new
        self.stream = stream
        self.count = count
        self.interval = 1.0 / rate_hz
        self.lat_hash = lat_hash

    def run(self) -> None:
        for i in range(1, self.count + 1):
            now_ms = int(time.time() * 1000)
            sid = f"{now_ms}-{i}"
            fields = {"biz": f"plain-{i:04d}", "ts": str(now_ms), "seq": str(i)}
            self.new.xadd(self.stream, fields, id=sid)
            self.new.hset(self.lat_hash, sid, str(now_ms))
            time.sleep(self.interval)


class _BenchPlainConsumer(threading.Thread):
    """Plain XREADGROUP -> work -> XACK, no dedup round trip."""

    def __init__(self, new: Redis, stream: str, count: int, lat_hash: str,
                 stop_event: threading.Event, work_ms: float = 2.0):
        super().__init__(name="bench-plain-consumer", daemon=True)
        self.new = new
        self.stream = stream
        self.count = count
        self.lat_hash = lat_hash
        self.stop_event = stop_event
        self.work_ms = work_ms
        self.seen = 0
        self.latencies_ms: list[float] = []

    def run(self) -> None:
        while not self.stop_event.is_set() and self.seen < self.count:
            reply = self.new.xreadgroup(
                GROUP, "bench-plain", streams={self.stream: ">"},
                count=10, block=200,
            )
            if not reply:
                continue
            for _s, messages in reply:
                for sid, _fields in messages:
                    self.seen += 1
                    time.sleep(self.work_ms / 1000.0)
                    self.new.xack(self.stream, GROUP, sid)
                    created = self.new.hget(self.lat_hash, sid)
                    if created is not None:
                        self.latencies_ms.append(
                            time.time() * 1000.0 - float(created)
                        )


class _BenchCutProducer(threading.Thread):
    """Dual-writes the same explicit ID to both Redis instances."""

    def __init__(self, old: Redis, new: Redis, stream: str, count: int,
                 rate_hz: float, lat_hash: str):
        super().__init__(name="bench-cut-producer", daemon=True)
        self.old = old
        self.new = new
        self.stream = stream
        self.count = count
        self.interval = 1.0 / rate_hz
        self.lat_hash = lat_hash

    def run(self) -> None:
        for i in range(1, self.count + 1):
            now_ms = int(time.time() * 1000)
            sid = f"{now_ms}-{i}"
            fields = {"biz": f"cut-{i:04d}", "ts": str(now_ms), "seq": str(i)}
            self.old.xadd(self.stream, fields, id=sid)
            self.new.xadd(self.stream, fields, id=sid)
            self.new.hset(self.lat_hash, sid, str(now_ms))
            time.sleep(self.interval)


class _BenchCutConsumer(threading.Thread):
    """New-Redis consumer with the cross-instance HSETNX idempotency gate."""

    def __init__(self, new: Redis, stream: str, count: int, lat_hash: str,
                 stop_event: threading.Event, work_ms: float = 2.0):
        super().__init__(name="bench-cut-consumer", daemon=True)
        self.new = new
        self.stream = stream
        self.count = count
        self.lat_hash = lat_hash
        self.stop_event = stop_event
        self.work_ms = work_ms
        self.seen = 0
        self.executed = 0
        self.latencies_ms: list[float] = []

    def process_message(self, sid: str, fields: dict) -> None:
        self.seen += 1
        time.sleep(self.work_ms / 1000.0)
        won = self.new.hsetnx(
            BENCH_DEDUP, fields["biz"],
            f"new:bench-cut:{sid}",
        )
        if won:
            self.executed += 1
        self.new.xack(self.stream, GROUP, sid)
        created = self.new.hget(self.lat_hash, sid)
        if created is not None:
            self.latencies_ms.append(
                time.time() * 1000.0 - float(created)
            )

    def run(self) -> None:
        while not self.stop_event.is_set() and self.seen < self.count:
            reply = self.new.xreadgroup(
                GROUP, "bench-cut", streams={self.stream: ">"},
                count=10, block=200,
            )
            if not reply:
                continue
            for _s, messages in reply:
                for sid, fields in messages:
                    self.process_message(sid, fields)


def _reset_bench(r: Redis, stream: str) -> None:
    r.delete(stream)
    try:
        r.xgroup_destroy(stream, GROUP)
    except Exception:
        pass
    ensure_group(r, stream, GROUP)


def _wait_stream_depth(r: Redis, stream: str, expected: int,
                       timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if r.xlen(stream) >= expected:
            return
        time.sleep(0.2)
    log(f"bench wait timeout: stream {stream} has {r.xlen(stream)} < {expected}")


def _wait_samples(consumer, expected: int, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if len(consumer.latencies_ms) >= expected:
            return
        time.sleep(0.1)
    log(
        f"bench samples short: {len(consumer.latencies_ms)} < {expected}"
    )


def run_benchmark(old: Redis, new: Redis) -> dict:
    """P99 end-to-end latency: no-cutover path vs dual-write + idempotency."""
    count = 600
    rate = 40

    plain_stream = BENCH_STREAM + ":plain"
    plain_lat = BENCH_LAT + ":plain"
    new.delete(plain_stream, plain_lat)
    ensure_group(new, plain_stream, GROUP)
    plain_stop = threading.Event()
    plain_producer = _BenchPlainProducer(new, plain_stream, count, rate,
                                         plain_lat)
    plain_consumer = _BenchPlainConsumer(new, plain_stream, count, plain_lat,
                                         plain_stop)
    plain_producer.start()
    plain_consumer.start()
    plain_producer.join(timeout=40)
    _wait_stream_depth(new, plain_stream, count, timeout_s=40)
    _wait_samples(plain_consumer, count, timeout_s=30)
    plain_stop.set()
    plain_consumer.join(timeout=15)

    cut_stream = BENCH_STREAM + ":cut"
    cut_lat = BENCH_LAT + ":cut"
    _reset_bench(old, cut_stream)
    _reset_bench(new, cut_stream)
    new.delete(BENCH_DEDUP, cut_lat)
    cut_stop = threading.Event()
    cut_producer = _BenchCutProducer(old, new, cut_stream, count, rate,
                                     cut_lat)
    cut_consumer = _BenchCutConsumer(new, cut_stream, count, cut_lat, cut_stop)
    cut_producer.start()
    cut_consumer.start()
    cut_producer.join(timeout=40)
    _wait_stream_depth(new, cut_stream, count, timeout_s=40)
    _wait_samples(cut_consumer, count, timeout_s=30)
    cut_stop.set()
    cut_consumer.join(timeout=15)

    plain_vals = plain_consumer.latencies_ms
    cut_vals = cut_consumer.latencies_ms
    results = {
        "plain_p50_ms": round(percentile(plain_vals, 50), 2),
        "plain_p99_ms": round(percentile(plain_vals, 99), 2),
        "plain_count": len(plain_vals),
        "cutover_p50_ms": round(percentile(cut_vals, 50), 2),
        "cutover_p99_ms": round(percentile(cut_vals, 99), 2),
        "cutover_count": len(cut_vals),
        "cutover_executed": cut_consumer.executed,
        "p99_delta_ms": round(
            percentile(cut_vals, 99) - percentile(plain_vals, 99), 2
        ),
        "budget_ms": 150,
        "samples_complete": len(plain_vals) == count
        and len(cut_vals) == count,
        "within_budget": (
            percentile(cut_vals, 99) - percentile(plain_vals, 99)
        ) <= 150,
    }
    log(
        "BENCH plain P99={plain_p99_ms}ms ({plain_count}) "
        "cutover P99={cutover_p99_ms}ms ({cutover_count}) "
        "delta={p99_delta_ms}ms within_150ms={within_budget}".format(**results)
    )
    return results


def take_checkpoints(old: Redis, new: Redis, label: str) -> dict:
    snap = {
        "label": label,
        "at": time.strftime("%H:%M:%S"),
        "old": pending_snapshot(old, MAIN_STREAM, GROUP),
        "new": pending_snapshot(new, MAIN_STREAM, GROUP),
    }
    log(
        f"CHECKPOINT {label}: old pending={snap['old']['group_pending']} "
        f"(lag={snap['old']['group_lag']}, "
        f"by={snap['old']['by_consumer']}) | new pending="
        f"{snap['new']['group_pending']} (lag={snap['new']['group_lag']}, "
        f"by={snap['new']['by_consumer']})"
    )
    return snap


def final_audit(old: Redis, new: Redis) -> dict:
    deadline = time.monotonic() + 30
    while not MANIFEST_PATH.exists() and time.monotonic() < deadline:
        time.sleep(0.5)
    manifest = json.loads(MANIFEST_PATH.read_text())
    old_entries = old.xrange(MAIN_STREAM, min="-", max="+")
    new_entries = new.xrange(MAIN_STREAM, min="-", max="+")
    old_ids = [sid for sid, _ in old_entries]
    new_ids = [sid for sid, _ in new_entries]
    old_id_set = set(old_ids)
    new_dual_ids = [sid for sid in new_ids if sid in old_id_set]
    new_only_ids = [sid for sid in new_ids if sid not in old_id_set]

    dedup = new.hgetall(DEDUP_KEY)
    effects = new.hgetall(EFFECT_KEY)
    effect_keys = list(effects.keys())
    # Each instance's own ledger, read independently from that instance.
    old_ledger = old.hgetall(LOCAL_LEDGER_KEY)
    new_ledger = new.hgetall(LOCAL_LEDGER_KEY)

    def ledger_outcome(ledger: dict, sid: str) -> str:
        if sid not in ledger:
            return "missing"
        return json.loads(ledger[sid]).get("outcome", "missing")

    # Every dual-write ID must be explainable independently on each instance.
    per_item = []
    for sid, fields in old_entries:
        biz = fields["biz"]
        owner_token = dedup.get(biz)
        effect_rec = json.loads(effects[biz]) if biz in effects else None
        per_item.append(
            {
                "sid": sid,
                "biz": biz,
                "phase": "dual",
                "old_side": ledger_outcome(old_ledger, sid),
                "new_side": ledger_outcome(new_ledger, sid),
                "idempotency_owner": owner_token,
                "effect_seq": effect_rec["seq"] if effect_rec else None,
                "effect_status": effect_rec["status"] if effect_rec else None,
            }
        )
    for sid, fields in new_entries:
        if sid in old_id_set:
            continue
        biz = fields["biz"]
        owner_token = dedup.get(biz)
        effect_rec = json.loads(effects[biz]) if biz in effects else None
        per_item.append(
            {
                "sid": sid,
                "biz": biz,
                "phase": "new-only",
                "old_side": "not-replicated",
                "new_side": ledger_outcome(new_ledger, sid),
                "idempotency_owner": owner_token,
                "effect_seq": effect_rec["seq"] if effect_rec else None,
                "effect_status": effect_rec["status"] if effect_rec else None,
            }
        )

    owner_sides = Counter(
        (token.split(":", 1)[0] if token else "none")
        for token in dedup.values()
    )
    reaper_only_ids = set(manifest.get("reaper_only_ids", []))
    by_sid = {row["sid"]: row for row in per_item}
    reaper_only_audit = [
        {
            "sid": sid,
            "biz": by_sid[sid]["biz"],
            "old_side": by_sid[sid]["old_side"],
            "new_side": by_sid[sid]["new_side"],
            "idempotency_owner": by_sid[sid]["idempotency_owner"],
            "effect_seq": by_sid[sid]["effect_seq"],
        }
        for sid in sorted(reaper_only_ids)
        if sid in by_sid
    ]
    reaper_only_owned = all(
        (row["idempotency_owner"] or "").startswith("old:")
        and row["old_side"] == "executed"
        and row["new_side"] == "deferred-to-reaper"
        for row in reaper_only_audit
    )
    reaper_executed_count = sum(
        1
        for row in reaper_only_audit
        if (row["idempotency_owner"] or "").startswith("old:cutover-reaper:")
    )
    assertions = {
        "dual_ids_match_on_both_instances": old_ids == new_dual_ids,
        "new_only_not_on_old_instance": not (set(new_only_ids) & old_id_set),
        "all_business_keys_have_one_effect": sorted(effect_keys)
        == sorted(dedup.keys()),
        "effect_count_equals_unique_items": len(effects) == manifest["total"],
        "old_group_pending_zero": old.xinfo_groups(MAIN_STREAM)[0]["pending"]
        == 0,
        "new_group_pending_zero": new.xinfo_groups(MAIN_STREAM)[0]["pending"]
        == 0,
        "old_group_lag_zero": old.xinfo_groups(MAIN_STREAM)[0]["lag"] == 0,
        "new_group_lag_zero": new.xinfo_groups(MAIN_STREAM)[0]["lag"] == 0,
        "no_duplicate_effect": len(effects) == len(set(dedup.keys())),
        "every_dual_id_audited_on_both_sides": all(
            row["old_side"] != "missing" and row["new_side"] != "missing"
            for row in per_item
            if row["phase"] == "dual"
        ),
        # Reaper-only IDs: exactly one effect on the old side (worker or
        # reaper after blackout), new side defers, and at least one blackout
        # item is recovered by the reaper itself.
        "reaper_only_ids_executed_once_on_old_side": (
            len(reaper_only_audit) == len(reaper_only_ids)
            and len(reaper_only_ids) > 0
            and reaper_only_owned
        ),
        "reaper_recovers_at_least_one_blackout_item": (
            reaper_executed_count >= 1
        ),
    }
    samples = {
        "executed_by_old_worker": [
            row for row in per_item
            if row["old_side"] == "executed"
        ][:3],
        "executed_by_new_worker": [
            row for row in per_item
            if row["new_side"] == "executed"
        ][:3],
        "old_superseded_by_new": [
            row for row in per_item
            if str(row["old_side"]).startswith("superseded")
        ][:3],
        "new_superseded_by_old": [
            row for row in per_item
            if str(row["new_side"]).startswith("superseded")
        ][:3],
        "reaper_recovered": [
            row for row in per_item
            if row["old_side"] == "executed"
            and row["idempotency_owner"]
            and row["idempotency_owner"].startswith("old:cutover-reaper:")
        ][:3],
        "new_only_after_cutover": [
            row for row in per_item if row["phase"] == "new-only"
        ][:3],
    }
    audit = {
        "counts": {
            "producer_dual": manifest["dual_count"],
            "producer_new_only": manifest["new_only_count"],
            "old_stream_entries": len(old_ids),
            "new_stream_entries": len(new_ids),
            "new_only_observed": len(new_only_ids),
            "unique_business_effects": len(effects),
            "dedup_keys": len(dedup),
            "effect_owner_sides": dict(owner_sides),
            "old_ledger_rows": len(old_ledger),
            "new_ledger_rows": len(new_ledger),
            "reaper_only_total": len(reaper_only_ids),
            "reaper_only_reaped_after_blackout": reaper_executed_count,
        },
        "assertions": assertions,
        "all_passed": all(assertions.values()),
        "samples": samples,
        "reaper_only_audit": reaper_only_audit,
        "per_item": per_item,
    }
    return audit


def run_orchestrator_peer() -> None:
    old = make_redis("LAB_OLD")
    new = make_redis("LAB_NEW")
    cleanup_main(old, new)
    ensure_group(old, MAIN_STREAM, GROUP)
    ensure_group(new, MAIN_STREAM, GROUP)
    idem = Idempotency(new)

    log("phase 0: buggy no-idempotency baseline (reproduces double execute)")
    buggy = run_buggy_baseline(old, new)

    log("phase 1: start continuous producer + both consumers (dual-write)")
    new.set(SIGNAL_START, "1", ex=DEMO_TTL)
    stop_consumers = threading.Event()
    old_worker = Consumer(
        old, "old", OLD_CONSUMER, MAIN_STREAM, GROUP, work_ms=8,
        stop_event=stop_consumers, idem=idem, crash_at=14,
        leave_in_flight_on_crash=True,
    )
    new_worker = Consumer(
        new, "new", NEW_CONSUMER, MAIN_STREAM, GROUP, work_ms=12,
        stop_event=stop_consumers, idem=idem,
    )
    old_worker.start()
    new_worker.start()
    checkpoints = []
    time.sleep(10)
    checkpoints.append(take_checkpoints(old, new, "T+10s dual-write steady"))
    time.sleep(12)
    checkpoints.append(
        take_checkpoints(old, new, "T+22s after old-worker blackout")
    )

    log("phase 2: cutover flag -> producer writes new Redis only")
    new.set(SIGNAL_CUTOVER, "1", ex=DEMO_TTL)
    time.sleep(25)
    checkpoints.append(
        take_checkpoints(old, new, "T+47s new-only writes, old PEL frozen")
    )

    log("phase 3: stop producer, then reap old group to zero pending")
    new.set(SIGNAL_STOP, "1", ex=DEMO_TTL)
    time.sleep(6)
    # Simulate the unreachable tail window: the old worker is already gone and
    # the new side is briefly unavailable, so some dual-write IDs have been
    # processed by nobody.  The cutover reaper must give each one a unique,
    # auditable result instead of losing or duplicating it.
    stop_consumers.set()
    old_worker.join(timeout=5)
    new_worker.join(timeout=5)
    log("both workers offline; reaper now drains the old group alone")
    reaper = Reaper(old, new, MAIN_STREAM, idem)
    reap_report = reaper.drain()
    # Restart a fresh new consumer to finish any new-only tail entries.
    tail_stop = threading.Event()
    tail_worker = Consumer(
        new, "new", "new-tail-worker", MAIN_STREAM, GROUP, work_ms=3,
        stop_event=tail_stop, idem=idem,
    )
    tail_worker.start()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if new.xinfo_groups(MAIN_STREAM)[0]["pending"] == 0:
            break
        time.sleep(0.5)
    tail_stop.set()
    tail_worker.join(timeout=5)
    checkpoints.append(take_checkpoints(old, new, "final after reaper"))

    audit = final_audit(old, new)
    benchmark = run_benchmark(old, new)

    consumer_stats = {
        "old_worker": {
            "seen": old_worker.seen,
            "executed": old_worker.executed,
            "skipped": old_worker.skipped,
            "crashed": old_worker.crashed,
            "orphaned_in_pel": old_worker.orphaned_on_crash,
        },
        "new_worker": {
            "seen": new_worker.seen,
            "executed": new_worker.executed,
            "skipped": new_worker.skipped,
        },
        "new_tail_worker": {
            "seen": tail_worker.seen,
            "executed": tail_worker.executed,
            "skipped": tail_worker.skipped,
        },
    }
    report = {
        "buggy_baseline": buggy,
        "consumer_stats": consumer_stats,
        "reaper": reap_report,
        "checkpoints": checkpoints,
        "audit": audit,
        "latency_benchmark": benchmark,
    }
    out = OUT_DIR / "cutover_report.json"
    out.write_text(json.dumps(report, indent=2))
    log(f"report written: {out}")
    log(f"AUDIT assertions all passed: {audit['all_passed']}")
    for name, ok in audit["assertions"].items():
        log(f"  {'OK ' if ok else 'FAIL'} {name}")


def main() -> None:
    peer = os.environ.get("LAB_PEER", "0")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if peer == "0":
        run_producer_peer()
    else:
        run_orchestrator_peer()


if __name__ == "__main__":
    main()
