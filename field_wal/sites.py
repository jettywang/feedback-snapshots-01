"""Create the two sqlite-utils-managed "field" databases used by the drill.

Each database carries:

* ``kv(marker)`` with a single ``marker`` row whose ``gen`` identifies the
  visible generation (``gen-1`` is the old snapshot, later generations are
  the current value);
* ``write_log`` with a PRIMARY KEY ``write_id`` so every confirmed write has
  a stable identity and can be counted exactly once after recovery.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from .receipts import atomic_write_json, now_iso

SITE_SPECS = [
    {
        "id": "site-a",
        "short": "a",
        "title": "第一库（长读事务 -> 切换报忙）",
        "filename": "site-a.db",
        "role": "busy_long_reader",
    },
    {
        "id": "site-b",
        "short": "b",
        "title": "第二库（切换完成、回执缺失后崩溃）",
        "filename": "site-b.db",
        "role": "crash_receipt_gap",
    },
]


def workdir_layout(workdir: str | Path) -> dict[str, Path]:
    workdir = Path(workdir)
    layout = {
        "workdir": workdir,
        "sites": workdir / "sites",
        "state": workdir / "state",
        "receipts": workdir / "state" / "receipts",
        "evidence": workdir / "evidence",
        "logs": workdir / "logs",
        "copy_b": workdir / "evidence" / "main-copy-site-b",
    }
    for key in ("sites", "state", "evidence", "logs", "copy_b"):
        layout[key].mkdir(parents=True, exist_ok=True)
    return layout


def initialize_sites(workdir: str | Path, run_id: str, *, reset: bool = True) -> dict[str, Any]:
    workdir = Path(workdir)
    if reset and workdir.exists():
        shutil.rmtree(workdir)
    layout = workdir_layout(workdir)

    import sqlite_utils

    sites: list[dict[str, Any]] = []
    for spec in SITE_SPECS:
        db_path = layout["sites"] / spec["filename"]
        db = sqlite_utils.Database(str(db_path))
        db.execute(
            "CREATE TABLE kv ("
            "key TEXT PRIMARY KEY, "
            "value TEXT NOT NULL, "
            "gen INTEGER NOT NULL)"
        )
        db.execute(
            "INSERT INTO kv(key, value, gen) VALUES ('marker', 'gen-1', 1)"
        )
        db.execute(
            "CREATE TABLE write_log ("
            "write_id TEXT PRIMARY KEY, "
            "site TEXT NOT NULL, "
            "seq INTEGER NOT NULL, "
            "note TEXT, "
            "run_id TEXT, "
            "committed_at TEXT NOT NULL)"
        )
        seed_id = f"seed-{spec['id']}-001"
        db.execute(
            "INSERT INTO write_log(write_id, site, seq, note, run_id, committed_at) "
            "VALUES (?, ?, 1, 'baseline confirmed write', ?, ?)",
            (seed_id, spec["id"], run_id, now_iso()),
        )
        db.conn.commit()
        db.close()

        sites.append(
            {
                "id": spec["id"],
                "short": spec["short"],
                "title": spec["title"],
                "role": spec["role"],
                "path": str(db_path.resolve()),
                "seed_write_id": seed_id,
                "chaos_write_id": f"indep-{spec['id']}-001",
                "snapshot_write_id": f"snap-{spec['id']}-001",
            }
        )

    manifest = {
        "schema": "field-wal-drill-manifest/1",
        "run_id": run_id,
        "created_at": now_iso(),
        "workdir": str(workdir.resolve()),
        "sites": sites,
    }
    atomic_write_json(layout["evidence"] / "manifest.json", manifest)
    return manifest


def load_manifest(workdir: str | Path) -> dict[str, Any]:
    path = Path(workdir) / "evidence" / "manifest.json"
    return json.loads(path.read_text(encoding="utf-8"))
