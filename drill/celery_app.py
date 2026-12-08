"""Celery application factory.

Two independent apps are built from the same task code but point at different
brokers: ``old`` goes through the reply-pause proxy in front of the legacy
Redis (LAB_OLD_HOST), ``new`` talks directly to the new Redis
(LAB_NEW_HOST).  Results are additionally kept in the shared SQLite ledger so
the final slot->execution-id listing is independent of either broker.
"""
from __future__ import annotations

import hashlib
import os
import socket
import time

from celery import Celery
from celery.signals import worker_ready

from . import config
from .ledger import Ledger

RUN_ID = os.environ.get("DRILL_RUN_ID", "run-local")


@worker_ready.connect
def _drill_worker_ready(sender=None, **kwargs):
    # Module-level receiver so Celery's default weak signal reference keeps it
    # alive (a nested factory-local function would be garbage collected).
    role = os.environ.get("DRILL_ROLE", "worker")
    try:
        ready_dir = config.runtime_dir() / "ready"
        ready_dir.mkdir(parents=True, exist_ok=True)
        (ready_dir / role).write_text(
            f"pid={os.getpid()} ts_ms={config.now_ms()} "
            f"app={os.environ.get('DRILL_PROFILE', role)}\n",
            encoding="utf-8")
    except Exception:  # pragma: no cover - readiness marker is best-effort
        pass


def _worker_node() -> str:
    role = os.environ.get("DRILL_ROLE", "worker")
    return f"{role}@{socket.gethostname()}:{os.getpid()}"


def build_app(profile: str) -> Celery:
    if profile == "old":
        broker_url = config.old_broker_url()
        backend_url = config.old_backend_url()
    elif profile == "new":
        broker_url = config.new_broker_url()
        backend_url = config.new_backend_url()
    else:  # pragma: no cover
        raise ValueError(f"unknown profile {profile!r}")

    app = Celery(f"drill-{profile}", broker=broker_url, backend=backend_url)
    app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        timezone="UTC",
        enable_utc=True,
        broker_connection_retry_on_startup=True,
        broker_connection_max_retries=10,
        worker_prefetch_multiplier=1,
        worker_concurrency=1,
        task_acks_late=False,
        result_expires=7200,
        beat_max_loop_interval=config.TICK_INTERVAL,
        broker_transport_options={"visibility_timeout": 7200},
        task_default_queue="celery",
    )

    @app.task(bind=True, name=config.TASK_RECONCILE, max_retries=0)
    def reconcile_slot(self, group_name, slot_key, scheduled_at_ms, phase,
                        scheduler_profile):
        ledger = Ledger()
        started_ms = config.now_ms()
        node = _worker_node()
        digest = hashlib.sha256(
            f"{RUN_ID}|{slot_key}".encode("utf-8")).hexdigest()[:16]
        work_ms = 18 + int(digest[:4], 16) % 55  # 18..72ms simulated reconcile
        time.sleep(work_ms / 1000.0)
        finished_ms = config.now_ms()
        result = {
            "ok": True,
            "run_id": RUN_ID,
            "group": group_name,
            "slot_key": slot_key,
            "phase": phase,
            "scheduler_profile": scheduler_profile,
            "celery_task_id": self.request.id,
            "worker_node": node,
            "digest": digest,
            "rows_checked": 1200 + int(digest[:6], 16) % 8000,
            "work_ms": work_ms,
        }
        try:
            ledger.complete_slot(
                slot_key=slot_key,
                task_id=self.request.id,
                worker_node=node,
                pid=os.getpid(),
                started_ms=started_ms,
                finished_ms=finished_ms,
                scheduled_at_ms=int(scheduled_at_ms),
                result=result,
            )
        except Exception as exc:  # pragma: no cover - ledger must be robust
            ledger.record_slot_error(slot_key=slot_key, task_id=self.request.id,
                                     error=repr(exc))
            raise
        finally:
            ledger.close()
        return result

    @app.task(bind=True, name=config.TASK_MANUAL, max_retries=0)
    def manual_reconcile(self, seq, role, route, submitted_at_ms,
                         kind="manual"):
        ledger = Ledger()
        started_ms = config.now_ms()
        time.sleep(0.008 + (int(seq) % 5) * 0.004)
        finished_ms = config.now_ms()
        result = {
            "ok": True,
            "run_id": RUN_ID,
            "ticket": f"MAN-{RUN_ID[-6:]}-{int(seq):05d}",
            "seq": int(seq),
            "role": role,
            "route": route,
            "kind": kind,
            "celery_task_id": self.request.id,
            "worker_node": _worker_node(),
            "items_reconciled": 40 + (int(seq) * 7) % 220,
            "started_at_ms": started_ms,
            "finished_at_ms": finished_ms,
        }
        try:
            ledger.complete_manual(self.request.id, finished_ms, result)
        except Exception as exc:  # pragma: no cover
            ledger.fail_manual(self.request.id, repr(exc))
            raise
        finally:
            ledger.close()
        return result

    return app
