"""Run identity and on-disk artifacts shared by lab peers and the reviewer.

A lab invocation gives every peer container the same ``LAB_EXPERIMENT`` tag
and bind-mounts the repository at ``/work``. Artifacts therefore land in
``notifycutover-out/<run-id>/`` inside the frozen workspace, where the
desktop review can replay them after the run.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]


def run_id() -> str:
    return (os.environ.get('LAB_EXPERIMENT')
            or os.environ.get('NOTIFY_RUN_ID')
            or 'local-' + uuid.uuid4().hex[:12])


def output_root() -> Path:
    configured = os.environ.get('NOTIFY_OUT')
    if configured:
        return Path(configured)
    return REPO_ROOT / 'notifycutover-out'


class RunPaths:
    def __init__(self, run: Optional[str] = None):
        self.run_id = run or run_id()
        self.root = output_root() / self.run_id
        self.notify_dir = self.root / 'notify'
        self.pressure_dir = self.root / 'pressure'
        self.control_dir = self.root / 'control'
        for directory in (self.notify_dir, self.pressure_dir, self.control_dir):
            directory.mkdir(parents=True, exist_ok=True)
        self.topology_ready = self.control_dir / 'topology-ready.json'
        self.authority = self.control_dir / 'authority.json'
        self.pressure_ready = self.pressure_dir / 'ready.json'
        self.pressure_summary = self.pressure_dir / 'summary.json'
        self.pressure_send_log = self.pressure_dir / 'send-log.jsonl'
        self.send_log = self.notify_dir / 'sends.jsonl'
        self.revocation_log = self.notify_dir / 'revocations.jsonl'
        self.event_log = self.notify_dir / 'events.jsonl'
        self.migration_log = self.notify_dir / 'migration.jsonl'
        self.metric_log = self.notify_dir / 'broker-metrics.jsonl'
        self.plan_path = self.notify_dir / 'plan.json'
        self.verdict_path = self.notify_dir / 'verdict.json'
        self.report_path = self.notify_dir / 'report.md'
        self.snapshots_path = self.notify_dir / 'broker-snapshots.json'


class JsonlRecorder:
    """Append-only JSONL recorder safe for concurrent producer threads."""

    def __init__(self, path: Path, flush_every: int = 64):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = path.open('a', encoding='utf-8')
        self._count = 0
        self._flush_every = flush_every

    def write(self, kind: str, **fields: Any) -> Dict[str, Any]:
        record = {'kind': kind, 'ts_wall': time.time(), 'ts_mono': time.monotonic(), **fields}
        line = json.dumps(record, ensure_ascii=False, separators=(',', ':'), default=str)
        with self._lock:
            self._fh.write(line + '\n')
            self._count += 1
            if self._count % self._flush_every == 0:
                self._fh.flush()
        return record

    def flush(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.flush()

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.flush()
                self._fh.close()


def write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f'.tmp-{os.getpid()}-{threading.get_ident()}')
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str),
                   encoding='utf-8')
    tmp.replace(path)


def read_json(path: Path, retries: int = 1, delay: float = 0.2) -> Optional[Dict[str, Any]]:
    for _ in range(max(1, retries)):
        try:
            if path.is_file():
                return json.loads(path.read_text(encoding='utf-8'))
        except (json.JSONDecodeError, OSError):
            pass
        time.sleep(delay)
    return None


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    records: List[Dict[str, Any]] = []
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def wait_for_json(path: Path, timeout: float, poll: float = 0.2) -> Optional[Dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        payload = read_json(path, retries=1)
        if payload is not None:
            return payload
        time.sleep(poll)
    return None
