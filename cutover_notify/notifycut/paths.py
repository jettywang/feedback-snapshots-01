"""Filesystem layout for one drill run (shared by every process).

All long-lived processes (broker, consumer, writer) run inside the same lab
client container and share this run directory, which lives on the bind-mounted
worktree so the host can inspect every artifact after the run.
"""
import json
import time
import uuid
from pathlib import Path

BROKER_PORT = 18081
WRITER_PORT = 18082


class RunPaths:
    def __init__(self, root=None, run_id=None):
        self.cutover_dir = Path(__file__).resolve().parents[1]
        self.data_root = Path(root) if root else (self.cutover_dir / "run-data")
        self.run_id = run_id or (
            time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
        )
        self.dir = self.data_root / self.run_id
        self.logs = self.dir / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)

        self.queue = self.dir / "queue.jsonl"
        self.ledger_db = self.dir / "notifications.sqlite3"
        self.authority_file = self.dir / "authority.json"
        self.consumer_offset = self.dir / "consumer.offset"
        self.consumer_ready = self.dir / "consumer.ready"
        self.broker_ready = self.dir / "broker.ready"
        self.writer_ready = self.dir / "writer.ready"
        self.verdict_path = self.dir / "verdict.json"
        self.report_path = self.dir / "report.txt"
        self.run_config_path = self.dir / "run-config.json"

        self.broker_port = BROKER_PORT
        self.writer_port = WRITER_PORT
        self.broker_url = f"http://127.0.0.1:{BROKER_PORT}"
        self.writer_url = f"http://127.0.0.1:{WRITER_PORT}"

    @classmethod
    def from_dir(cls, run_dir):
        run_dir = Path(run_dir).resolve()
        obj = cls.__new__(cls)
        obj.cutover_dir = Path(__file__).resolve().parents[1]
        obj.data_root = run_dir.parent
        obj.run_id = run_dir.name
        obj.dir = run_dir
        obj.logs = run_dir / "logs"
        obj.queue = run_dir / "queue.jsonl"
        obj.ledger_db = run_dir / "notifications.sqlite3"
        obj.authority_file = run_dir / "authority.json"
        obj.consumer_offset = run_dir / "consumer.offset"
        obj.consumer_ready = run_dir / "consumer.ready"
        obj.broker_ready = run_dir / "broker.ready"
        obj.writer_ready = run_dir / "writer.ready"
        obj.verdict_path = run_dir / "verdict.json"
        obj.report_path = run_dir / "report.txt"
        obj.run_config_path = run_dir / "run-config.json"
        obj.broker_port = BROKER_PORT
        obj.writer_port = WRITER_PORT
        obj.broker_url = f"http://127.0.0.1:{BROKER_PORT}"
        obj.writer_url = f"http://127.0.0.1:{WRITER_PORT}"
        return obj

    def write_authority(self, authority):
        tmp = self.authority_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({"authority": authority}), encoding="utf-8")
        tmp.replace(self.authority_file)

    def read_authority(self):
        try:
            return json.loads(self.authority_file.read_text(encoding="utf-8")).get(
                "authority", "old"
            )
        except (FileNotFoundError, json.JSONDecodeError):
            return "old"
