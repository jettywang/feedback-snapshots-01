#!/usr/bin/env python3
"""Batch import receipt walkthrough on a temporary database.

Runs three batches, fails a constraint in the middle batch, then replays the
same input order with the failing value fixed. Every key reported by the
receipt is looked up again from a freshly opened connection.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlite_utils import Database  # noqa: E402

INPUT = [
    {"id": 1, "env": "prod", "name": "first", "slot": "a"},
    {"id": 2, "env": "prod", "name": "second", "slot": "b"},
    {"id": 3, "env": "prod", "name": "third", "slot": "c"},
    # Middle batch starts with an approved record, then a normal record
    # triggers the UNIQUE constraint on slot.
    {"id": 4, "env": "prod", "name": "middle starts approved", "slot": "d"},
    {"id": 5, "env": "prod", "name": "middle breaks", "slot": "d"},
    # This row fails the column policy, so it never reaches SQLite.
    {"id": 6, "env": "prod", "name": "policy excluded", "slot": "f", "secret": "x"},
    # Third batch is never attempted because the middle batch failed.
    {"id": 7, "env": "prod", "name": "third batch", "slot": "g"},
]

APPROVED = ["id", "env", "name", "slot"]


def open_db(path):
    db = Database(path)
    db.executescript(
        "CREATE TABLE settings (id INTEGER PRIMARY KEY, env TEXT NOT NULL, "
        "name TEXT NOT NULL, slot TEXT UNIQUE)"
    )
    return db


def replay_input(db, input_rows):
    return db["settings"].insert_all_with_receipt(
        input_rows, pk="id", batch_size=3, column_policy=APPROVED
    )


def describe(receipt):
    out = []
    for batch in receipt.batches:
        out.append(
            {
                "batch": batch.batch_number,
                "end": batch.end,
                "approved": batch.approved,
                "written": batch.written,
                "confirmed": batch.confirmed,
                "committed": batch.committed,
                "keys": [{"index": i, "key": k} for i, k in batch.keys],
                "pending": list(batch.pending),
                "rejected": list(batch.rejected),
                "error": batch.error,
            }
        )
    return out


def main():
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "receipt-demo.db"
    db = open_db(path)

    first = replay_input(db, INPUT)
    print("== first run ==")
    print(json.dumps({"rows": first.rows, "batches": describe(first)}, indent=2))

    reader = Database(path)
    print("\nread-back of committed keys (fresh connection):")
    for index, key in first.batches[0].keys:
        row = reader["settings"].get(key)
        print(
            f"  input[{index}] -> key={key} -> stored id={row['id']} "
            f"name={row['name']!r}"
        )

    fixed = [dict(row) if row["id"] != 5 else {**row, "slot": "e"} for row in INPUT]
    second = replay_input(db, fixed)
    print("\n== replay with fixed middle row ==")
    print(json.dumps({"rows": second.rows, "batches": describe(second)}, indent=2))

    print("\nreplay of first batch points at real rows:")
    for index, key in second.batches[0].keys:
        row = reader["settings"].get(key)
        print(
            f"  input[{index}] -> key={key} -> stored id={row['id']} "
            f"name={row['name']!r}"
        )

    print("\nfinal stored rows:")
    for row in reader["settings"].rows_where(order_by="id"):
        print(" ", row)

    total = reader["settings"].count
    print(f"\nfinal row count: {total}")
    assert "secret" not in reader["settings"].columns_dict
    assert sorted(row["id"] for row in reader["settings"].rows) == [1, 2, 3, 4, 5, 7]
    reader.close()
    db.close()


if __name__ == "__main__":
    main()
