"""Create an independent read-only review database from a source database.

Every copied row is registered in a key-mapping table that records:
  * the review-copy row number (a display convenience only),
  * the REAL source composite key values,
  * a deterministic content hash.

Copy row numbers are never used to trace source rows. Tables without a
confirmable key are sent to a manual-review queue instead of being mapped by
position. A per-table transaction means one failed table never destroys
evidence already committed for other tables.
"""

from __future__ import annotations

import argparse
import json
import os
import uuid

from common import (
    base_tables,
    columns,
    connect_ro,
    connect_rw,
    find_confirmed_key,
    now_iso,
    q,
    row_hash,
)

META_DDL = """
CREATE TABLE _copy_job (
    run_id TEXT PRIMARY KEY,
    source_path TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running', 'ok', 'failed'))
);

CREATE TABLE _copy_table_job (
    run_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('running', 'copied', 'failed', 'manual_review', 'no_key')
    ),
    key_columns TEXT,
    key_source TEXT,
    rows_copied INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    PRIMARY KEY (run_id, table_name)
);

CREATE TABLE _manual_review_queue (
    run_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    rows_observed INTEGER NOT NULL,
    sample_rows TEXT NOT NULL,
    queued_at TEXT NOT NULL
);
"""

REVIEW_RECORD_DDL = """
CREATE TABLE _review_record (
    review_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    reviewed_at TEXT NOT NULL,
    title TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('pass', 'fail')),
    detail TEXT NOT NULL
);
"""


def column_type_map(src, table):
    return {row[1]: (row[2] or "") for row in src.execute(
        f"PRAGMA table_info({q(table)})"
    ).fetchall()}


def create_mirror(dst, table, cols, types):
    defs = ", ".join(f"{q(col)} {types[col]}" for col in cols)
    dst.execute(f"CREATE TABLE {q(table)} ({defs})")


def create_mapping(dst, map_table, key_cols, cols):
    defs = [
        "review_rowno INTEGER NOT NULL",
        "source_rowid INTEGER NOT NULL",
    ]
    defs += [f"{q('key_' + col)} TEXT NOT NULL" for col in key_cols]
    defs += ["key_columns_json TEXT NOT NULL", "content_sha256 TEXT NOT NULL"]
    dst.execute(f"CREATE TABLE {q(map_table)} ({', '.join(defs)})")
    dst.execute(
        f"CREATE INDEX {q(map_table + '_key_idx')} ON {q(map_table)} "
        f"({', '.join(q('key_' + col) for col in key_cols)})"
    )


def queue_manual(dst, run_id, table, src, reason):
    cols = columns(src, table)
    total = src.execute(f"SELECT COUNT(*) FROM {q(table)}").fetchone()[0]
    sample = [
        dict(row)
        for row in src.execute(
            f"SELECT * FROM {q(table)} LIMIT 3"
        ).fetchall()
    ]
    dst.execute(
        "INSERT INTO _manual_review_queue "
        "(run_id, table_name, reason, rows_observed, sample_rows, queued_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (run_id, table, reason, total, json.dumps(sample, ensure_ascii=False),
         now_iso()),
    )
    dst.execute(
        "INSERT INTO _copy_table_job "
        "(run_id, table_name, status, key_columns, key_source, rows_copied, "
        "error, started_at, finished_at) VALUES (?, ?, 'manual_review', "
        "NULL, NULL, 0, ?, ?, ?)",
        (run_id, table, reason, now_iso(), now_iso()),
    )


def copy_table(dst, src, run_id, table, inject_failure):
    cols = columns(src, table)
    types = column_type_map(src, table)
    key = find_confirmed_key(src, table)
    started = now_iso()
    if key is None:
        queue_manual(
            dst,
            run_id,
            table,
            src,
            "no confirmable PRIMARY KEY or UNIQUE constraint; "
            "held for manual review, never mapped by copy position",
        )
        return "manual_review", 0, None

    key_cols, key_source = key
    map_table = table + "__key_map"
    dst.execute(
        "INSERT INTO _copy_table_job "
        "(run_id, table_name, status, key_columns, key_source, started_at) "
        "VALUES (?, ?, 'running', ?, ?, ?)",
        (run_id, table, json.dumps(key_cols), key_source, started),
    )
    # One transaction per table: a failure here rolls back only this table.
    dst.execute("BEGIN")
    try:
        create_mirror(dst, table, cols, types)
        create_mapping(dst, map_table, key_cols, cols)
        order = ", ".join(q(col) for col in cols)
        rows = src.execute(
            f"SELECT rowid AS _src_rowid, * FROM {q(table)} ORDER BY {order}"
        ).fetchall()
        insert_sql = (
            f"INSERT INTO {q(table)} "
            f"({', '.join(q(col) for col in cols)}) "
            f"VALUES ({', '.join('?' for _ in cols)})"
        )
        copied = 0
        for row in rows:
            values = [row[col] for col in cols]
            dst.execute(insert_sql, values)
            review_rowno = dst.execute("SELECT last_insert_rowid()").fetchone()[0]
            content = {col: row[col] for col in cols}
            key_values = [row[col] for col in key_cols]
            dst.execute(
                f"INSERT INTO {q(map_table)} "
                f"(review_rowno, source_rowid, "
                f"{', '.join(q('key_' + col) for col in key_cols)}, "
                "key_columns_json, content_sha256) VALUES "
                f"({', '.join('?' for _ in range(4 + len(key_cols)))})",
                [review_rowno, row["_src_rowid"], *key_values,
                 json.dumps(key_cols), row_hash(content)],
            )
            copied += 1
            if inject_failure and table == "access_grant" and copied == 2:
                raise RuntimeError(
                    "injected failure: review storage fault while copying "
                    "'access_grant' (simulated copy-establishment failure)"
                )
        dst.commit()
    except Exception as exc:  # roll back the whole failed table
        dst.rollback()
        dst.execute(
            "UPDATE _copy_table_job SET status = 'failed', rows_copied = 0, "
            "error = ?, finished_at = ? WHERE run_id = ? AND table_name = ?",
            (str(exc), now_iso(), run_id, table),
        )
        dst.commit()
        return "failed", 0, str(exc)

    dst.execute(
        "UPDATE _copy_table_job SET status = 'copied', rows_copied = ?, "
        "finished_at = ? WHERE run_id = ? AND table_name = ?",
        (copied, now_iso(), run_id, table),
    )
    dst.commit()
    return "copied", copied, None


def build(source_path, review_path, inject_failure):
    if os.path.exists(review_path):
        os.remove(review_path)
    src = connect_ro(source_path)
    dst = connect_rw(review_path)
    run_id = "run-" + uuid.uuid4().hex[:12]
    dst.executescript(META_DDL)
    dst.execute(
        "INSERT INTO _copy_job (run_id, source_path, started_at, status) "
        "VALUES (?, ?, ?, 'running')",
        (run_id, source_path, now_iso()),
    )
    dst.commit()
    overall = "ok"
    try:
        for table in base_tables(src):
            status, _count, error = copy_table(
                dst, src, run_id, table, inject_failure
            )
            if status == "failed":
                overall = "failed"
        dst.executescript(REVIEW_RECORD_DDL)
    finally:
        dst.execute(
            "UPDATE _copy_job SET status = ?, finished_at = ? WHERE run_id = ?",
            (overall, now_iso(), run_id),
        )
        dst.commit()
        src.close()
        dst.close()
    return run_id, overall


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source_path")
    parser.add_argument("review_path")
    parser.add_argument(
        "--inject-failure",
        action="store_true",
        help="simulate a storage fault while copying access_grant",
    )
    args = parser.parse_args()
    run_id, overall = build(
        args.source_path, args.review_path, args.inject_failure
    )
    print(f"run_id={run_id} status={overall} review_db={args.review_path}")
    if overall == "failed":
        raise SystemExit(3)


if __name__ == "__main__":
    main()
