"""Environment and path configuration for the cutover drill.

The Linux laboratory (``.feedback/lab.py`` + ``laboratory/worker.py``)
provisions two Redis 7 instances on a private network and exports::

    LAB_OLD_HOST / LAB_OLD_PORT   # first independent Redis generation
    LAB_NEW_HOST / LAB_NEW_PORT   # second independent Redis generation
    LAB_PEER / LAB_PEERS          # this client's index / total peer count
    LAB_EXPERIMENT                # shared run tag for one lab invocation

When those variables are absent the config falls back to loopback defaults so
the same drill runs on a developer host with two local Redis servers.
"""
from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_ROOT.parent
RUNS_ROOT = PACKAGE_ROOT / 'runs'

DEFAULT_QUEUE = 'pcl-tasks'
DEFAULT_EXCHANGE = 'pcl-events'

#: Kombu Redis priority_steps: raw priority n maps to the largest step <= n.
#: 0..2 -> band 0 (bare queue key, lowest), 3..5 -> 3, 6..8 -> 6, 9 -> 9.
PRIORITY_STEPS = (0, 3, 6, 9)

#: Business priority classes used by the drill, mapped onto Kombu priorities.
CLASS_PRIORITY = {
    'low': 0,
    'normal': 3,
    'high': 6,
    'urgent': 9,
}

#: Acceptance budgets from the task statement.
URGENT_P99_BUDGET_MS = 150.0
LOW_SERVICE_BUDGET_MS = 2000.0
PROMOTE_AFTER_MS = 500.0
FAIR_SLICE_STREAK = 2


@dataclass(frozen=True)
class Endpoint:
    name: str
    host: str
    port: int
    db: int = 0

    @property
    def kombu_url(self) -> str:
        return f'redis://{self.host}:{self.port}/{self.db}'

    @property
    def redis_url(self) -> str:
        return self.kombu_url

    def redis_kwargs(self) -> dict:
        return {'host': self.host, 'port': self.port, 'db': self.db,
                'decode_responses': True}


def _endpoint(side: str) -> Endpoint:
    host = os.environ.get(f'LAB_{side.upper()}_HOST') or '127.0.0.1'
    port_raw = os.environ.get(f'LAB_{side.upper()}_PORT')
    port = int(port_raw) if port_raw else 6379
    db_raw = os.environ.get(f'LAB_{side.upper()}_DB')
    db = int(db_raw) if db_raw else 0
    return Endpoint(name=side, host=host, port=port, db=db)


@dataclass
class LabConfig:
    run_id: str
    old: Endpoint
    new: Endpoint
    peer: int = 0
    peers: int = 1
    queue: str = DEFAULT_QUEUE
    exchange: str = DEFAULT_EXCHANGE
    promote_after_ms: float = PROMOTE_AFTER_MS
    fair_slice_streak: int = FAIR_SLICE_STREAK
    urgent_p99_budget_ms: float = URGENT_P99_BUDGET_MS
    low_budget_ms: float = LOW_SERVICE_BUDGET_MS
    run_dir: Path = field(default_factory=lambda: RUNS_ROOT / 'default')

    @property
    def prefix(self) -> str:
        """Redis key / queue-name prefix unique to this run."""
        return f'pcl-{self.run_id}'

    @property
    def task_queue(self) -> str:
        return f'{self.prefix}-{self.queue}'

    @property
    def task_exchange(self) -> str:
        return f'{self.prefix}-{self.exchange}'

    def ensure_dirs(self) -> Path:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        return self.run_dir

    def path(self, name: str) -> Path:
        return self.run_dir / name


def new_run_id() -> str:
    tag = os.environ.get('LAB_EXPERIMENT')
    if tag:
        return tag.strip()
    return time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8]


def load_config(run_id: str | None = None, *,
                old: Endpoint | None = None,
                new: Endpoint | None = None,
                run_dir: Path | str | None = None) -> LabConfig:
    run_id = run_id or os.environ.get('PCL_RUN_ID') or new_run_id()
    peer = int(os.environ.get('LAB_PEER', '0') or 0)
    peers = int(os.environ.get('LAB_PEERS', '1') or 1)
    cfg = LabConfig(
        run_id=run_id,
        old=old or _endpoint('old'),
        new=new or _endpoint('new'),
        peer=peer,
        peers=peers,
    )
    if run_dir is not None:
        cfg.run_dir = Path(run_dir)
    elif os.environ.get('PCL_RUN_DIR'):
        cfg.run_dir = Path(os.environ['PCL_RUN_DIR'])
    else:
        cfg.run_dir = RUNS_ROOT / run_id
    return cfg
