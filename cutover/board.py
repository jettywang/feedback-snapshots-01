"""Shared-state coordination between the three peer containers.

All peer containers bind-mount the same repository worktree at ``/work``, so the
drill coordinates phase transitions and collects fragments through JSON files
under ``<repo>/.cutover-state/<experiment>/``. Control files are written
atomically (temp file + rename); only peer 0 acts as controller, every peer
writes its own fragment and request-id ledger.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

import cutover

PHASE_FILE = "phase.json"
READY_FILE = "ready.json"
TOPOLOGY_FILE = "topology.json"
PROXY_FILE = "proxy.json"
FRAGMENT_PREFIX = "peer-"
IDS_SUFFIX = ".ids.jsonl"
REPORT_FILE = "report.json"
REPORT_MD = "report.md"
FAULT_LOG = "faults.jsonl"
SAMPLE_LOG = "samples.jsonl"


def state_dir(experiment: str) -> Path:
    repo_root = Path(cutover.__file__).resolve().parents[1]
    directory = repo_root / ".cutover-state" / experiment
    directory.mkdir(parents=True, exist_ok=True)
    return directory


class PhaseBoard:
    def __init__(self, experiment: str):
        self.experiment = experiment
        self.dir = state_dir(experiment)
        self._seq = 0
        self._lock = threading.Lock()

    def path(self, name: str) -> Path:
        return self.dir / name

    def write_json(self, name: str, payload: dict[str, Any]) -> Path:
        target = self.path(name)
        tmp = target.with_name(f".{name}.{os.getpid()}.tmp")
        tmp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        tmp.replace(target)
        return target

    def read_json(self, name: str) -> dict | None:
        target = self.path(name)
        if not target.exists():
            return None
        try:
            return json.loads(target.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    def append_jsonl(self, name: str, record: dict) -> None:
        with self.path(name).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def read_jsonl(self, name: str) -> list[dict]:
        target = self.path(name)
        if not target.exists():
            return []
        rows = []
        for line in target.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return rows

    def set_ready(self, payload: dict) -> None:
        self.write_json(READY_FILE, {"ts": time.time(), **payload})

    def wait_for_ready(self, timeout: float = 120.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            payload = self.read_json(READY_FILE)
            if payload is not None:
                return payload
            time.sleep(0.1)
        raise TimeoutError("timed out waiting for controller ready marker")

    def set_phase(self, phase: str, **extra: Any) -> dict:
        with self._lock:
            self._seq += 1
            payload = {"phase": phase, "seq": self._seq, "ts": time.time(), **extra}
        self.write_json(PHASE_FILE, payload)
        return payload

    def current_phase(self) -> str:
        payload = self.read_json(PHASE_FILE)
        return payload.get("phase") if payload else "init"

    def wait_phase(self, wanted: str, timeout: float = 240.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            payload = self.read_json(PHASE_FILE)
            if payload and payload.get("phase") == wanted:
                return payload
            time.sleep(0.05)
        raise TimeoutError(f"timed out waiting for phase {wanted}")

    def write_fragment(self, peer: int, stats: dict) -> None:
        self.write_json(f"{FRAGMENT_PREFIX}{peer}.json", stats)

    def write_ids(self, peer: int, ids_by_feedback: dict[str, list[str]]) -> None:
        target = self.path(f"{FRAGMENT_PREFIX}{peer}{IDS_SUFFIX}")
        with target.open("w", encoding="utf-8") as handle:
            for feedback, ids in ids_by_feedback.items():
                for request_id in ids:
                    handle.write(json.dumps({"fb": feedback, "rid": request_id}) + "\n")

    def read_fragments(self, peer_count: int, timeout: float = 60.0) -> list[dict]:
        deadline = time.monotonic() + timeout
        fragments: list[dict] = []
        while time.monotonic() < deadline:
            fragments = []
            missing = False
            for peer in range(peer_count):
                payload = self.read_json(f"{FRAGMENT_PREFIX}{peer}.json")
                if payload is None:
                    missing = True
                    break
                fragments.append(payload)
            if not missing and len(fragments) == peer_count:
                return fragments
            time.sleep(0.5)
        return fragments


class RedirectLogCounter(logging.Handler):
    """Counts the library's ASK/MOVED/connection debug events per peer."""

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.ask_seen = 0
        self.moved_seen = 0
        self.connection_errors = 0
        self.timeout_errors = 0
        self._lock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        message = record.getMessage()
        with self._lock:
            if "ASK error received" in message:
                self.ask_seen += 1
            elif "MOVED error received" in message:
                self.moved_seen += 1
            if "ConnectionError received" in message:
                self.connection_errors += 1
            elif "TimeoutError received" in message:
                self.timeout_errors += 1

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "ask_seen": self.ask_seen,
                "moved_seen": self.moved_seen,
                "connection_errors": self.connection_errors,
                "timeout_errors": self.timeout_errors,
            }


def install_redirect_counter() -> RedirectLogCounter:
    counter = RedirectLogCounter()
    cluster_logger = logging.getLogger("redis.cluster")
    cluster_logger.setLevel(logging.DEBUG)
    cluster_logger.addHandler(counter)
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.WARNING)
    return counter


class SlotRefreshCounter:
    """Counts ``AfterSlotsCacheRefreshEvent`` dispatches (MOVED slot patches).

    The listener is registered on a cluster client's EventDispatcher; the event
    class is supplied at registration time from ``redis.cluster``.
    """

    def __init__(self):
        self.moved_patches = 0
        self._lock = threading.Lock()

    def listen(self, event) -> None:
        with self._lock:
            self.moved_patches += 1

    def snapshot(self) -> dict:
        with self._lock:
            return {"moved_patches": self.moved_patches}


def attach_slot_counter(client, counter: SlotRefreshCounter) -> None:
    from redis.cluster import AfterSlotsCacheRefreshEvent

    client._event_dispatcher.register_listeners(
        {AfterSlotsCacheRefreshEvent: [counter]}
    )
