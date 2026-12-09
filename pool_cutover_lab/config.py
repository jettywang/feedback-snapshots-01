"""Endpoint and run configuration for the T28 producer-pool cutover drill."""
from __future__ import annotations

import json
import os
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parents[0]
RUNS_DIR = PACKAGE_DIR / "runs"

DEFAULT_OLD_HOST = "10.4.1.2"
DEFAULT_NEW_HOST = "10.4.1.3"
MGMT_PORT = 15672


@dataclass(frozen=True)
class Endpoint:
    label: str
    host: str
    port: int = 5672
    mgmt_port: int = MGMT_PORT
    user: str = "lab"
    password: str = "lab"
    vhost: str = "/"
    memory: bool = False

    def amqp_url(self) -> str:
        if self.memory:
            return f"memory://t28-{self.label}"
        return (
            f"amqp://{self.user}:{self.password}@{self.host}:{self.port}"
            f"{self.vhost if self.vhost.startswith('/') else '/' + self.vhost}"
        )

    @property
    def mgmt_base(self) -> str:
        return f"http://{self.host}:{self.mgmt_port}"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Endpoint":
        return cls(**data)


@dataclass
class DrillConfig:
    run_id: str
    run_dir: Path
    old: Endpoint
    new: Endpoint
    pool_limit: int = 4
    short_threads: int = 8
    short_per_thread: int = 25
    fleet_peers: int = 3
    fleet_limit: int = 2
    fleet_per_peer: int = 60
    fleet_duration_s: float = 20.0
    p99_limit_ms: float = 90.0
    memory_mode: bool = False

    def endpoint_host(self, endpoint: "Endpoint") -> str:
        return f"t28-{endpoint.label}" if endpoint.memory else endpoint.host

    @property
    def confirmation_path(self) -> Path:
        return self.run_dir / "cutover_confirmed.json"

    @property
    def report_path(self) -> Path:
        return self.run_dir / "report.json"

    def queue(self, name: str) -> str:
        return f"t28-{self.run_id}-{name}"

    def to_json(self, path: Path) -> None:
        payload = asdict(self)
        payload["run_dir"] = str(self.run_dir)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False),
                         encoding="utf-8")

    @classmethod
    def from_json(cls, path: Path) -> "DrillConfig":
        data = json.loads(path.read_text(encoding="utf-8"))
        data["run_dir"] = Path(data["run_dir"])
        data["old"] = Endpoint.from_dict(data["old"])
        data["new"] = Endpoint.from_dict(data["new"])
        return cls(**data)

    def ensure_dir(self) -> Path:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        return self.run_dir


def _endpoint(label: str, host_env: str, default_host: str,
              memory: bool = False) -> Endpoint:
    if memory:
        return Endpoint(label=label, host=f"memory-{label}", memory=True)
    return Endpoint(
        label=label,
        host=os.environ.get(host_env, default_host),
        port=int(os.environ.get(f"LAB_{label.upper()}_PORT", "5672")),
        mgmt_port=int(os.environ.get(f"LAB_{label.upper()}_MGMT_PORT",
                                     str(MGMT_PORT))),
        user=os.environ.get("LAB_USER", "lab"),
        password=os.environ.get("LAB_PASSWORD", "lab"),
        vhost=os.environ.get("LAB_VHOST", "/"),
    )


def load_config(memory: bool = False, run_id: str | None = None) -> DrillConfig:
    run_id = run_id or os.environ.get("T28_RUN_ID") or (
        os.environ.get("LAB_EXPERIMENT", "").strip() or uuid.uuid4().hex[:10])
    run_dir = RUNS_DIR / run_id
    cfg = DrillConfig(
        run_id=run_id,
        run_dir=run_dir,
        old=_endpoint("old", "LAB_OLD_HOST", DEFAULT_OLD_HOST, memory),
        new=_endpoint("new", "LAB_NEW_HOST", DEFAULT_NEW_HOST, memory),
        memory_mode=memory,
        pool_limit=int(os.environ.get("T28_POOL_LIMIT", "4")),
        short_threads=int(os.environ.get("T28_SHORT_THREADS", "8")),
        short_per_thread=int(os.environ.get("T28_SHORT_PER_THREAD", "25")),
        fleet_peers=int(os.environ.get("T28_FLEET_PEERS", "3")),
        fleet_limit=int(os.environ.get("T28_FLEET_LIMIT", "2")),
        fleet_per_peer=int(os.environ.get("T28_FLEET_PER_PEER", "60")),
        fleet_duration_s=float(os.environ.get("T28_FLEET_DURATION", "20")),
    )
    cfg.ensure_dir()
    return cfg
