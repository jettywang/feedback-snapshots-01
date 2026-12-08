"""Shared configuration and the *effective timetable* for the cutover drill.

The timetable is defined on a common 5-second grid anchored at ``t0`` (written
into ``state.json`` by the orchestrator).  Every scheduler instance decides
due slots against this same grid; per-instance clock skew is simulated by
shifting the scheduler's local view of the clock, never the grid itself.
"""
from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DRILL_DIR = REPO_ROOT / "drill"
OUT_DIR = Path(os.environ.get("DRILL_OUT") or (DRILL_DIR / "out"))

GRID_SECONDS = 5
CUT_GRID = 12          # handover boundary: cut = t0 + 12*5s = t0 + 60s
END_GRID = 26          # last scheduled grid: end = t0 + 26*5s = t0 + 130s
TICK_INTERVAL = 0.2    # scheduler tick cadence (seconds)
FAULT_PAUSE_MS = 500   # old-broker reply-path pause duration

# grid steps are multiples of GRID_SECONDS:
#   reconcile : 10s before and after the switch (the headline beat)
#   rollup    : 20s before -> 5s after (the group that changes frequency)
GROUPS = {
    "reconcile": {
        "title": "对账任务(每10秒)",
        "old_step": 2,   # 2 * 5s = 10s
        "new_step": 2,   # 10s after cutover
    },
    "rollup": {
        "title": "对账汇总(交接改频组 20s->5s)",
        "old_step": 4,   # 4 * 5s = 20s
        "new_step": 1,   # 1 * 5s = 5s
    },
}

TASK_RECONCILE = "drill.reconcile_slot"
TASK_MANUAL = "drill.manual_reconcile"

PROXY_LISTEN_HOST = "127.0.0.1"
PROXY_LISTEN_PORT = int(os.environ.get("DRILL_PROXY_PORT", "16379"))
CONTROL_PORT = int(os.environ.get("DRILL_CONTROL_PORT", "16380"))

# Simulated clock skew (ms) for the two independent Beat instances.
OFFSET_MS = {"old": int(os.environ.get("DRILL_OFFSET_MS_OLD", "400")),
             "new": int(os.environ.get("DRILL_OFFSET_MS_NEW", "-300"))}


def old_endpoint() -> tuple[str, int]:
    return (os.environ.get("LAB_OLD_HOST", "10.4.1.2"),
            int(os.environ.get("LAB_OLD_PORT", "6379")))


def new_endpoint() -> tuple[str, int]:
    return (os.environ.get("LAB_NEW_HOST", "10.4.1.3"),
            int(os.environ.get("LAB_NEW_PORT", "6379")))


def old_broker_url() -> str:
    # Old data path is fronted by the fault-injection reply-pause proxy.
    return f"redis://{PROXY_LISTEN_HOST}:{PROXY_LISTEN_PORT}/0"


def old_backend_url() -> str:
    return f"redis://{PROXY_LISTEN_HOST}:{PROXY_LISTEN_PORT}/1"


def new_broker_url() -> str:
    host, port = new_endpoint()
    return f"redis://{host}:{port}/0"


def new_backend_url() -> str:
    host, port = new_endpoint()
    return f"redis://{host}:{port}/1"


def runtime_dir() -> Path:
    return Path(os.environ.get("DRILL_RUNTIME") or "/tmp/drill-runtime")


def ledger_path() -> Path:
    return runtime_dir() / "ledger.sqlite"


def state_path() -> Path:
    return runtime_dir() / "state.json"


def load_state() -> dict:
    with open(state_path(), "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_state(state: dict) -> None:
    runtime_dir().mkdir(parents=True, exist_ok=True)
    tmp = state_path().with_name("state.json.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(state_path())
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "state.json").write_text(
        json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def now_ms() -> int:
    return int(time.time() * 1000)


def align_t0(lead_seconds: float = 15.0) -> int:
    """Next 5s grid boundary at least ``lead_seconds`` in the future."""
    return int(math.ceil((time.time() + lead_seconds) / GRID_SECONDS) * GRID_SECONDS)


def slot_epoch(t0: int, grid_index: int) -> int:
    return t0 + grid_index * GRID_SECONDS


def expected_slots(state: dict) -> list[dict]:
    """The authoritative effective timetable (union of both phases).

    The boundary grid index ``cut_grid`` belongs to BOTH profiles so that the
    two independent Beats race the same slot; the ledger fence makes the race
    resolve to exactly one execution.
    """
    t0 = int(state["t0"])
    cut = int(state["cut_grid"])
    end = int(state["end_grid"])
    slots: dict[str, dict] = {}

    for group, cfg in GROUPS.items():
        for grid_index in range(0, cut + 1):
            if grid_index % cfg["old_step"] != 0:
                continue
            key = f"{group}-g{grid_index:03d}"
            slots[key] = {
                "slot_key": key,
                "group": group,
                "group_title": cfg["title"],
                "grid_index": grid_index,
                "scheduled_epoch": slot_epoch(t0, grid_index),
                "scheduled_at_ms": slot_epoch(t0, grid_index) * 1000,
                "phase": "cutover" if grid_index == cut else "old",
                "cadence": f"{cfg['old_step'] * GRID_SECONDS}s",
                "profiles": ["old"],
            }

        for grid_index in range(cut, end + 1):
            if grid_index % cfg["new_step"] != 0:
                continue
            key = f"{group}-g{grid_index:03d}"
            if key in slots:
                slots[key]["profiles"].append("new")
                slots[key]["phase"] = "cutover"
                slots[key]["cadence"] = (
                    f"{cfg['old_step'] * GRID_SECONDS}s->"
                    f"{cfg['new_step'] * GRID_SECONDS}s")
            else:
                slots[key] = {
                    "slot_key": key,
                    "group": group,
                    "group_title": cfg["title"],
                    "grid_index": grid_index,
                    "scheduled_epoch": slot_epoch(t0, grid_index),
                    "scheduled_at_ms": slot_epoch(t0, grid_index) * 1000,
                    "phase": "new",
                    "cadence": f"{cfg['new_step'] * GRID_SECONDS}s",
                    "profiles": ["new"],
                }

    return sorted(slots.values(), key=lambda item: (item["scheduled_at_ms"], item["group"]))


def due_for_profile(profile: str, skewed_now_epoch: float, state: dict) -> list[dict]:
    """Slots that this (skewed-clock) Beat instance considers due now."""
    cut = int(state["cut_grid"])
    result = []
    for slot in expected_slots(state):
        grid_index = slot["grid_index"]
        if profile == "old":
            if "old" not in slot["profiles"] or grid_index > cut:
                continue
        elif profile == "new":
            if "new" not in slot["profiles"] or grid_index < cut:
                continue
        else:  # pragma: no cover - defensive
            continue
        if slot["scheduled_epoch"] <= skewed_now_epoch:
            result.append(slot)
    return result
