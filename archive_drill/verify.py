"""Independent verification of a review database.

Opens the source read-only and the review copy read-only, then writes two
review records INTO the review database (before it is made read-only):

  RR-001  composite-key round trip: duplicate display rows are distinct and
          every review row maps back to exactly the right source row.
  RR-002  copy-failure evidence: when a table failed to copy, already
          committed mapping/manual evidence stays readable and usable.
"""

from __future__ import annotations

import argparse
import json

from common import connect_ro, now_iso, q, row_hash

TABLE = "case_event"
MAP_TABLE = TABLE + "__key_map"


def integrity_ok(conn):
    return conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def duplicate_display_rows(src):
    # Display columns = non-key columns. Two distinct composite keys can
    # present identical display content, which is exactly the review trap.
    all_cols = [row[1] for row in src.execute(
        f'PRAGMA table_info("{TABLE}")'
    ).fetchall()]
    key_cols = ["case_id", "event_seq"]
    cols = [col for col in all_cols if col not in key_cols]
    col_list = ", ".join(q(col) for col in cols)
    return [
        dict(row)
        for row in src.execute(
            f"SELECT {col_list}, COUNT(*) AS n FROM {q(TABLE)} "
            f"GROUP BY {col_list} HAVING COUNT(*) > 1 ORDER BY {col_list}"
        ).fetchall()
    ]


def review_composite_key(src, rev):
    key_cols = json.loads(
        rev.execute(
            "SELECT key_columns FROM _copy_table_job "
            "WHERE table_name = ? AND status = 'copied'",
            (TABLE,),
        ).fetchone()[0]
    )
    dupes = duplicate_display_rows(src)
    detail = {"duplicate_display_groups": dupes, "checks": []}

    # 1. Every review mapping row resolves to exactly one source row via the
    #    real composite key, and content hashes match.
    key_list = ", ".join(q(col) for col in key_cols)
    mappings = rev.execute(
        f"SELECT * FROM {q(MAP_TABLE)} ORDER BY review_rowno"
    ).fetchall()
    mismatches = 0
    position_traps = 0
    for mapping in mappings:
        key_values = [mapping["key_" + col] for col in key_cols]
        where = " AND ".join(f"{q(col)} = ?" for col in key_cols)
        source_row = src.execute(
            f"SELECT rowid AS _rid, * FROM {q(TABLE)} WHERE {where}",
            key_values,
        ).fetchall()
        if len(source_row) != 1:
            mismatches += 1
            continue
        source_row = source_row[0]
        data_cols = [col for col in source_row.keys() if col != "_rid"]
        content = {col: source_row[col] for col in data_cols}
        if row_hash(content) != mapping["content_sha256"]:
            mismatches += 1
        if source_row["_rid"] != mapping["review_rowno"]:
            position_traps += 1
        if source_row["_rid"] != mapping["source_rowid"]:
            mismatches += 1

    detail["checks"].append(
        {
            "name": "all mappings resolve to exactly one source row "
            "with identical content hash",
            "mapped_rows": len(mappings),
            "mismatches": mismatches,
        }
    )
    detail["checks"].append(
        {
            "name": "review row number differs from source rowid "
            "(proves row numbers cannot be used to trace source rows)",
            "position_trap_rows": position_traps,
        }
    )

    # 2. The identical-display pair are distinct composite keys.
    if dupes:
        cols = list(dupes[0].keys())
        cols.remove("n")
        where = " AND ".join(f"{q(col)} = ?" for col in cols)
        params = [dupes[0][col] for col in cols]
        distinct = src.execute(
            f"SELECT {key_list} FROM {q(TABLE)} WHERE {where} ORDER BY "
            f"{key_list}",
            params,
        ).fetchall()
        detail["identical_display_distinct_keys"] = [list(row) for row in distinct]

    verdict = (
        "pass"
        if mismatches == 0 and len(mappings) > 0 and len(dupes) >= 1
        else "fail"
    )
    return verdict, detail


def review_failure_evidence(src, rev):
    jobs = [dict(row) for row in rev.execute(
        "SELECT table_name, status, rows_copied, error "
        "FROM _copy_table_job ORDER BY table_name"
    )]
    detail = {"table_jobs": jobs, "checks": []}
    failed = [job for job in jobs if job["status"] == "failed"]

    # Evidence from successfully copied tables remains present and usable.
    case_count = rev.execute(f"SELECT COUNT(*) FROM {q(TABLE)}").fetchone()[0]
    map_count = rev.execute(f"SELECT COUNT(*) FROM {q(MAP_TABLE)}").fetchone()[0]
    source_count = src.execute(f"SELECT COUNT(*) FROM {q(TABLE)}").fetchone()[0]
    detail["checks"].append(
        {
            "name": "case_event evidence still complete after another table failed",
            "source_rows": source_count,
            "review_rows": case_count,
            "mapping_rows": map_count,
        }
    )

    manual = [dict(row) for row in rev.execute(
        "SELECT table_name, reason, rows_observed, sample_rows "
        "FROM _manual_review_queue"
    )]
    detail["manual_review_queue"] = manual

    # The failed table must have left no partial mirror behind.
    failed_left_no_partial = True
    for job in failed:
        exists = rev.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (job["table_name"],),
        ).fetchone()
        if exists:
            failed_left_no_partial = False
    detail["checks"].append(
        {
            "name": "failed tables rolled back fully (no partial copy)",
            "failed_tables": [job["table_name"] for job in failed],
            "no_partial_mirror": failed_left_no_partial,
        }
    )

    copied = [job for job in jobs if job["status"] == "copied"]
    # In a clean run with no failure this failure-specific review is marked
    # fail (not applicable); the injected-failure run must produce pass.
    verdict = (
        "pass"
        if len(failed) >= 1
        and case_count == source_count == map_count
        and failed_left_no_partial
        and len(manual) >= 1
        and len(copied) >= 1
        else "fail"
    )
    return verdict, detail


def write_record(rev, review_id, run_id, title, verdict, detail):
    rev.execute(
        "INSERT INTO _review_record "
        "(review_id, run_id, reviewed_at, title, verdict, detail) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            review_id,
            run_id,
            now_iso(),
            title,
            verdict,
            json.dumps(detail, ensure_ascii=False, indent=2),
        ),
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source_path")
    parser.add_argument("review_path", help="opened read-write to append records")
    args = parser.parse_args()

    src = connect_ro(args.source_path)
    rev = connect_ro(args.review_path)
    if not integrity_ok(src):
        raise SystemExit("source integrity check failed")
    if not integrity_ok(rev):
        raise SystemExit("review integrity check failed")

    run_id = rev.execute("SELECT run_id FROM _copy_job").fetchone()[0]
    v1, d1 = review_composite_key(src, rev)
    v2, d2 = review_failure_evidence(src, rev)

    # Re-open read-write only to append the two review records.
    rev.close()
    import sqlite3

    rw = sqlite3.connect(args.review_path)
    rw.row_factory = sqlite3.Row
    write_record(
        rw, "RR-001", run_id,
        "Composite-key round trip for identical display rows",
        v1, d1,
    )
    write_record(
        rw, "RR-002", run_id,
        "Evidence remains usable when copy establishment fails",
        v2, d2,
    )
    rw.commit()
    rw.close()
    src.close()
    print(f"RR-001={v1} RR-002={v2} run_id={run_id}")
    if v1 == "fail" or v2 == "fail":
        raise SystemExit(4)


if __name__ == "__main__":
    main()
