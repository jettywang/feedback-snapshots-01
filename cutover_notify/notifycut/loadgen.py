"""Concurrent mixed workload against the writer HTTP API.

Mix per logical request:
  * normal committed event;
  * inner savepoint rollback scenario (one committed sibling + one doomed
    credential that must never persist or notify);
  * duplicate submission credential (the same credential is posted 2-3 times,
    exercising idempotent retry handling).

Every logical credential is recorded in an Expectations map that the drill
reconciles against both PostgreSQL databases and the consumer ledger.
"""
import itertools
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .httpio import request_json


class RatePacer:
    """Global token schedule: start at most ``rate`` logical requests/second."""

    def __init__(self, rate):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self.lock = threading.Lock()
        self.next_at = time.monotonic()

    def wait(self):
        if self.interval == 0.0:
            return
        with self.lock:
            now = time.monotonic()
            target = max(now, self.next_at)
            self.next_at = target + self.interval
        delay = target - now
        if delay > 0:
            time.sleep(delay)


class Expectations:
    def __init__(self, run_id):
        self.run_id = run_id
        # credential -> {"alias": str, "kind": str, "phase": str,
        #                "event_id": str|None, "origin": str}
        self.committed = {}
        # credential -> alias (records expected to be absent everywhere)
        self.rolled_back = {}
        self.lock = threading.Lock()

    def add_committed(self, credential, alias, kind, phase, event_id=None,
                      origin="load"):
        with self.lock:
            self.committed.setdefault(credential, {
                "alias": alias, "kind": kind, "phase": phase,
                "event_id": event_id, "origin": origin,
            })
            if event_id:
                self.committed[credential]["event_id"] = event_id

    def add_rolled_back(self, credential, alias):
        with self.lock:
            self.rolled_back[credential] = alias

    def merge_phase(self, phase):
        with self.lock:
            self.committed.update(phase.committed)
            self.rolled_back.update(phase.rolled_back)


class PhaseStats:
    def __init__(self, name, tag):
        self.name = name
        self.tag = tag
        self.logical_requests = 0
        self.http_attempts = 0
        self.transport_retries = 0
        self.business_failures = []
        self.replay_responses = 0
        self.client_latency_ms = []
        self.lock = threading.Lock()

    def add_latency(self, ms):
        with self.lock:
            self.client_latency_ms.append(ms)

    def fail(self, detail):
        with self.lock:
            self.business_failures.append(detail[:300])


def _post_with_retry(url, payload, stats, attempts=4):
    for attempt in range(attempts):
        stats.http_attempts += 1
        started = time.monotonic()
        status, body = request_json("POST", url + "/events", payload=payload,
                                    timeout=15)
        elapsed_ms = (time.monotonic() - started) * 1000.0
        if status == 200 and body.get("ok") is True:
            stats.add_latency(elapsed_ms)
            return body
        if status == 0 and attempt < attempts - 1:
            stats.transport_retries += 1
            time.sleep(0.15 * (attempt + 1))
            continue
        stats.fail(f"status={status} body={str(body)[:200]} payload_cred="
                   f"{payload.get('credential')}")
        return None
    stats.fail(f"exhausted retries for {payload.get('credential')}")
    return None


def _record_response(exp, stats, credential, response, phase_tag, kind):
    if response is None:
        return
    if response.get("outcome") == "replayed":
        with stats.lock:
            stats.replay_responses += 1
    if kind == "inner_rollback":
        committed = response.get("committed", {})
        rolled = response.get("rolled_back", {})
        exp.add_committed(
            committed.get("credential", credential),
            committed.get("alias", response.get("alias", "?")),
            "rollback_committed", phase_tag,
            committed.get("event_id"),
        )
        exp.add_rolled_back(rolled.get("credential"), rolled.get("alias", "?"))
    else:
        exp.add_committed(
            response.get("credential", credential),
            response.get("alias", "?"),
            response.get("kind", kind), phase_tag,
            response.get("event_id"),
        )


def run_phase(writer_url, run_id, name, tag, seconds, concurrency, seed,
              expectations, rate_per_sec=0):
    """Run ``seconds`` of mixed concurrent load; return PhaseStats.

    ``rate_per_sec`` paces the GLOBAL logical-request start rate so the
    notification pipeline stays near real-time and P99 measurements compare
    cutover vs baseline under the same offered load.
    """
    stats = PhaseStats(name, tag)
    rng = random.Random(seed)
    counter = itertools.count(1)
    deadline = time.monotonic() + seconds
    pacer = RatePacer(rate_per_sec)

    def worker():
        while time.monotonic() < deadline:
            pacer.wait()
            if time.monotonic() >= deadline:
                break
            index = next(counter)
            suffix = f"{index:05d}-{rng.getrandbits(32):08x}"
            credential = f"{run_id}-{name}-{suffix}"
            choice = rng.random()
            if choice < 0.60:
                kind = "normal"
                payload = {"run_id": run_id, "credential": credential,
                           "kind": "normal", "phase": tag,
                           "payload": {"i": index, "mix": "normal"}}
                response = _post_with_retry(writer_url, payload, stats)
                with stats.lock:
                    stats.logical_requests += 1
                _record_response(expectations, stats, credential, response,
                                 tag, kind)
            elif choice < 0.85:
                kind = "inner_rollback"
                payload = {"run_id": run_id, "credential": credential,
                           "kind": "inner_rollback", "phase": tag,
                           "payload": {"i": index}}
                response = _post_with_retry(writer_url, payload, stats)
                with stats.lock:
                    stats.logical_requests += 1
                _record_response(expectations, stats, credential, response,
                                 tag, kind)
            else:
                kind = "duplicate"
                payload = {"run_id": run_id, "credential": credential,
                           "kind": "normal", "phase": tag,
                           "payload": {"i": index, "mix": "dup"}}
                first = _post_with_retry(writer_url, payload, stats)
                with stats.lock:
                    stats.logical_requests += 1
                _record_response(expectations, stats, credential, first, tag,
                                 "normal")
                # Duplicate submission credentials: retry the exact same write
                # 1-2 more times, as a client would after uncertain delivery.
                for repeat in range(1, 3):
                    repeat_payload = dict(payload)
                    repeat_payload["payload"] = {"i": index, "mix": f"dup-{repeat}"}
                    response = _post_with_retry(writer_url, repeat_payload, stats)
                    # _record_response counts every replayed response once.
                    _record_response(expectations, stats, credential, response,
                                     tag, "normal")

    with ThreadPoolExecutor(max_workers=concurrency,
                            thread_name_prefix=f"load-{name}") as pool:
        futures = [pool.submit(worker) for _ in range(concurrency)]
        for future in futures:
            future.result()
    return stats
