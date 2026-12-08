"""Celery Beat scheduler implementing the fenced effective timetable.

This is a real ``celery.beat.Scheduler`` loaded by the ``celery beat`` CLI
(``--scheduler=drill.fenced_scheduler.FencedSlotScheduler``).  On every tick it
computes the slots due on the shared 5s grid using THIS Beat instance's
(skewed) clock, atomically claims each slot in the shared ledger, and only
then publishes the Celery task with the ledger-assigned execution id.

Two Beat processes (old profile / +400ms clock, new profile / -300ms clock)
may both consider the handover-boundary slot due; the ledger unique claim is
the single-writer fence, so exactly one Celery execution id exists per slot.
"""
from __future__ import annotations

import logging
import os
import time

from celery.beat import Scheduler

from . import config
from .ledger import Ledger

log = logging.getLogger("drill.beat")

RECOVER_AFTER_MS = 3000
RECOVER_INTERVAL = 5.0


class FencedSlotScheduler(Scheduler):
    def __init__(self, app, *args, **kwargs):
        super().__init__(app, *args, **kwargs)
        self.profile = os.environ.get("DRILL_PROFILE", "old")
        self.offset_ms = int(os.environ.get("DRILL_CLOCK_OFFSET_MS", "0"))
        self.owner = f"beat-{self.profile}"
        self.ledger = Ledger()
        self._tried: set[str] = set()
        self._last_recover = 0.0
        self._announced = False
        log.info("FencedSlotScheduler constructed profile=%s offset=%sms pid=%s",
                 self.profile, self.offset_ms, os.getpid())

    def _announce_start(self) -> None:
        if self._announced:
            return
        self._announced = True
        self.ledger.event(
            "beat-start", self.owner,
            f"pid={os.getpid()} offset_ms={self.offset_ms} "
            f"scheduler=FencedSlotScheduler max_interval={self.max_interval}")

    def _dispatch(self, slot: dict, task_id: str) -> bool:
        attempt_ms = config.now_ms()
        try:
            self.app.send_task(
                config.TASK_RECONCILE,
                args=(slot["group"], slot["slot_key"],
                      slot["scheduled_at_ms"], slot["phase"], self.profile),
                task_id=task_id,
                headers={
                    "drill_slot": slot["slot_key"],
                    "drill_group": slot["group"],
                    "drill_profile": self.profile,
                    "drill_owner": self.owner,
                    "drill_clock_offset_ms": str(self.offset_ms),
                },
                retries=0,
            )
        except Exception as exc:  # noqa: BLE001 - beat must keep ticking
            self.ledger.mark_claim_error(slot["slot_key"], repr(exc))
            self.ledger.event("beat-send-error", self.owner,
                              f"{slot['slot_key']}: {exc!r}")
            log.exception("send_task failed for %s", slot["slot_key"])
            return False
        dispatched_ms = config.now_ms()
        self.ledger.mark_dispatched(slot["slot_key"], task_id,
                                    attempt_ms, dispatched_ms)
        latency = attempt_ms - int(slot["scheduled_at_ms"])
        self.ledger.event(
            "slot-dispatched", self.owner,
            f"{slot['slot_key']} task_id={task_id} "
            f"attempt_latency_ms={latency} clock_offset_ms={self.offset_ms}")
        log.info("dispatched %s -> %s (latency=%sms, owner=%s)",
                 slot["slot_key"], task_id, latency, self.owner)
        return True

    def _recover_own_stale(self) -> None:
        if time.time() - self._last_recover < RECOVER_INTERVAL:
            return
        self._last_recover = time.time()
        for row in self.ledger.stale_claims(max_age_ms=RECOVER_AFTER_MS):
            if row["claim_owner"] != self.owner:
                continue
            slot = {
                "slot_key": row["slot_key"], "group": row["group_name"],
                "scheduled_at_ms": row["scheduled_at_ms"], "phase": row["phase"],
            }
            self.ledger.event("slot-recover", self.owner,
                             f"re-sending stale claim {row['slot_key']} "
                             f"task_id={row['task_id']}")
            log.warning("recovering stale claim %s", row["slot_key"])
            self._dispatch(slot, row["task_id"])

    def tick(self):  # noqa: D401 - celery scheduler contract
        sent = 0
        try:
            self._announce_start()
            state = config.load_state()
            skewed_now = time.time() + self.offset_ms / 1000.0
            self.ledger.heartbeat(self.profile, os.getpid(),
                                  config.now_ms(), self.offset_ms, "")
            due_slots = config.due_for_profile(self.profile, skewed_now, state)
            for slot in due_slots:
                key = slot["slot_key"]
                if key in self._tried:
                    continue
                self._tried.add(key)
                claim = self.ledger.claim_slot(
                    slot_key=key,
                    group=slot["group"],
                    grid_index=slot["grid_index"],
                    scheduled_at_ms=slot["scheduled_at_ms"],
                    phase=slot["phase"],
                    cadence=slot["cadence"],
                    profiles=slot["profiles"],
                    owner=self.owner,
                    offset_ms=self.offset_ms,
                )
                if not claim["won"]:
                    self.ledger.event(
                        "slot-claim-lost", self.owner,
                        f"{key} owned by another Beat "
                        f"task_id={claim['task_id']}")
                    continue
                if self._dispatch(slot, claim["task_id"]):
                    sent += 1
            self._recover_own_stale()
        except Exception:  # noqa: BLE001 - never let one tick kill Beat
            log.exception("fenced scheduler tick failed")
        return 0.0 if sent else config.TICK_INTERVAL
