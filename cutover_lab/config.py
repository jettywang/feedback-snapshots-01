"""Environment and run configuration for the cutover drill.

The Linux lab fixture exposes ``LAB_OLD_HOST``/``LAB_OLD_PORT`` and
``LAB_NEW_HOST``/``LAB_NEW_PORT`` plus ``LAB_USER``/``LAB_PASSWORD``.  Sensible
defaults point at the prepared private experiment network so the same code can
be run inside the fixture without any extra flags.
"""
from __future__ import annotations

import json
import os
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNS_DIR = REPO_ROOT / "cutover_lab" / "runs"
EVIDENCE_DIR = REPO_ROOT / "cutover_lab" / "evidence"

DEFAULT_OLD_HOST = "10.4.1.2"
DEFAULT_NEW_HOST = "10.4.1.3"
DEFAULT_CREDENTIAL_USER = "lab"
DEFAULT_CREDENTIAL_PASSWORD = "lab"
MGMT_PORT = 15672


@dataclass(frozen=True)
class BrokerEndpoint:
    """One RabbitMQ generation: AMQP endpoint plus the management API."""

    label: str
    host: str
    port: int = 5672
    mgmt_port: int = MGMT_PORT
    user: str = DEFAULT_CREDENTIAL_USER
    password: str = DEFAULT_CREDENTIAL_PASSWORD
    vhost: str = "/"

    def amqp_kwargs(self) -> dict:
        return {
            "hostname": self.host,
            "port": self.port,
            "userid": self.user,
            "password": self.password,
            "virtual_host": self.vhost,
            "connect_timeout": 10,
        }

    @property
    def mgmt_base(self) -> str:
        return f"http://{self.host}:{self.mgmt_port}"

    def to_config(self) -> dict:
        return asdict(self)


@dataclass
class DrillConfig:
    """Everything one drill run needs."""

    run_id: str
    run_dir: Path
    old: BrokerEndpoint
    new: BrokerEndpoint
    events: int = 500
    pace_ms: float = 20.0
    reload_at_seq: int = 180
    cutover_boundary_seq: int = 320
    late_boundary_seq: int = 400
    backlog_min_depth: int = 120
    mode: str = "aligned"
    experiment: str = field(default_factory=lambda: os.environ.get("LAB_EXPERIMENT", "local"))

    @property
    def exchange_name(self) -> str:
        return f"t10-{self.run_id}-events"

    def indep_queue(self, subscription_id: str) -> str:
        return f"t10-{self.run_id}-indep-{subscription_id}"

    def group_queue(self, group_id: str) -> str:
        return f"t10-{self.run_id}-group-{group_id}"

    def uid(self, seq: int) -> str:
        return f"{self.run_id}-{seq:06d}"

    def ensure_run_dir(self) -> Path:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        return self.run_dir

    def write_json(self, name: str, payload: dict) -> Path:
        path = self.run_dir / name
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return path

    def to_producer_config(self) -> dict:
        return {
            "run_id": self.run_id,
            "experiment": self.experiment,
            "events": self.events,
            "pace_ms": self.pace_ms,
            "exchange": self.exchange_name,
            "uid_prefix": self.run_id,
            "barriers": [self.cutover_boundary_seq, self.late_boundary_seq],
            "run_dir": str(self.run_dir),
            "old": self.old.to_config(),
            "new": self.new.to_config(),
        }


def _endpoint(label: str, host_env: str, port_env: str, default_host: str) -> BrokerEndpoint:
    return BrokerEndpoint(
        label=label,
        host=os.environ.get(host_env, default_host),
        port=int(os.environ.get(port_env, "5672")),
        mgmt_port=int(os.environ.get(f"LAB_{label.upper()}_MGMT_PORT", str(MGMT_PORT))),
        user=os.environ.get("LAB_USER", DEFAULT_CREDENTIAL_USER),
        password=os.environ.get("LAB_PASSWORD", DEFAULT_CREDENTIAL_PASSWORD),
        vhost=os.environ.get("LAB_VHOST", "/"),
    )


def load_config(
    mode: str = "aligned",
    events: int = 500,
    pace_ms: float = 20.0,
    run_id: str | None = None,
) -> DrillConfig:
    run_id = run_id or uuid.uuid4().hex[:10]
    run_dir = RUNS_DIR / run_id
    config = DrillConfig(
        run_id=run_id,
        run_dir=run_dir,
        old=_endpoint("old", "LAB_OLD_HOST", "LAB_OLD_PORT", DEFAULT_OLD_HOST),
        new=_endpoint("new", "LAB_NEW_HOST", "LAB_NEW_PORT", DEFAULT_NEW_HOST),
        events=events,
        pace_ms=pace_ms,
        mode=mode,
    )
    # Keep checkpoint numbers inside the requested event count for short runs.
    if events < config.late_boundary_seq:
        config.cutover_boundary_seq = max(1, int(events * 0.62))
        config.late_boundary_seq = max(config.cutover_boundary_seq + 1, int(events * 0.82))
        config.reload_at_seq = max(1, int(events * 0.36))
        config.backlog_min_depth = max(1, int(config.reload_at_seq * 0.6))
    config.ensure_run_dir()
    return config
