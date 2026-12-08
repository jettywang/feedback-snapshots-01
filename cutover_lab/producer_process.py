"""Supervisor for the independent producer process."""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path

from .config import DrillConfig, REPO_ROOT


class ProducerProcess:
    def __init__(self, config: DrillConfig):
        self.config = config
        self.events: queue.Queue[dict] = queue.Queue()
        self.proc: subprocess.Popen | None = None
        self._reader: threading.Thread | None = None
        self.config_path = config.run_dir / "producer-config.json"
        self.config_path.write_text(
            json.dumps(config.to_producer_config(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def _read_stdout(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self.events.put(json.loads(line))
            except json.JSONDecodeError:
                self.events.put({"type": "raw", "line": line})

    def start(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "cutover_lab.roles", "producer",
             "--config", str(self.config_path)],
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._reader = threading.Thread(target=self._read_stdout, name="producer-stdout", daemon=True)
        self._reader.start()

    def send(self, command: dict) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(command) + "\n")
        self.proc.stdin.flush()

    def start_run(self) -> None:
        self.send({"cmd": "start"})

    def resume(self) -> None:
        self.send({"cmd": "resume"})

    def wait_event(self, event_type: str, seq: int | None = None, timeout: float = 120.0) -> dict:
        deadline = __import__("time").monotonic() + timeout
        while True:
            remaining = deadline - __import__("time").monotonic()
            if remaining <= 0:
                raise TimeoutError(f"producer event {event_type} seq={seq} timed out")
            try:
                event = self.events.get(timeout=min(0.5, remaining))
            except queue.Empty:
                if self.proc is not None and self.proc.poll() is not None:
                    raise RuntimeError(f"producer exited early with code {self.proc.returncode}")
                continue
            if event.get("type") == event_type and (seq is None or event.get("seq") == seq):
                return event
            if event.get("type") == "error":
                raise RuntimeError(f"producer error: {event}")

    def wait_done(self, timeout: float = 120.0) -> dict:
        event = self.wait_event("done", timeout=timeout)
        if self.proc is not None:
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        return event

    def terminate(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
