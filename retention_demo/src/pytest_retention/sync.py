"""File-based barriers that synchronize two local pytest collection processes.

The synchronization contract is expressed with pytest markers
(``@pytest.mark.sync_point(...)``) on the cooperating tests; the ``sync``
fixture hands those tests a :class:`SyncGate` backed by a shared ``sync/``
directory on the independent temp tree.  Signals are small atomic JSON files,
so two unrelated ``pytest`` processes can rendezvous without sockets or shared
memory.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any


class SyncTimeout(RuntimeError):
    """Raised when a marker-driven rendezvous does not complete in time."""


class SyncGate:
    def __init__(self, sync_dir: str | Path, timeout: float = 90.0,
                 poll_interval: float = 0.05):
        self.sync_dir = Path(sync_dir)
        self.sync_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.poll_interval = poll_interval

    def signal(self, name: str, payload: dict[str, Any] | None = None) -> Path:
        """Publish ``<name>.json`` atomically and return its path."""
        path = self.sync_dir / f"{name}.json"
        data: dict[str, Any] = {
            "name": name,
            "at_epoch": time.time(),
            "at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "pid": os.getpid(),
        }
        if payload:
            data.update(payload)
        tmp = self.sync_dir / f".{name}.tmp-{os.getpid()}-{int(time.time() * 1000)}"
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8")
        os.replace(tmp, path)
        return path

    def mark_ready(self, name: str) -> Path:
        path = self.sync_dir / name
        path.write_text(f"ready pid={os.getpid()} at={time.time()}\n", encoding="utf-8")
        return path

    def wait_for(self, name: str, timeout: float | None = None) -> dict[str, Any]:
        """Wait for ``<name>.json`` (or a bare ``<name>`` ready file)."""
        deadline = time.time() + (self.timeout if timeout is None else timeout)
        json_path = self.sync_dir / f"{name}.json"
        ready_path = self.sync_dir / name
        while time.time() < deadline:
            if json_path.is_file():
                try:
                    return json.loads(json_path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    pass
            if ready_path.is_file():
                return {"name": name, "pid": -1}
            time.sleep(self.poll_interval)
        raise SyncTimeout(
            f"timed out after {self.timeout if timeout is None else timeout:.0f}s "
            f"waiting for sync signal {name!r} in {self.sync_dir}"
        )

    def wait_for_file(self, path: str | Path, timeout: float | None = None) -> Path:
        target = Path(path)
        deadline = time.time() + (self.timeout if timeout is None else timeout)
        while time.time() < deadline:
            if target.is_file():
                return target
            time.sleep(self.poll_interval)
        raise SyncTimeout(f"timed out waiting for file {target}")

    @staticmethod
    def sha256_file(path: str | Path) -> str:
        digest = hashlib.sha256()
        with Path(path).open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 16), b""):
                digest.update(chunk)
        return digest.hexdigest()
