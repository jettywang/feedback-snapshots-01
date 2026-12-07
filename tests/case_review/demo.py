"""Run the unique-index audit against a normal, on-disk SQLite database.

Usage::

    python -m tests.case_review.demo [path/to/review.db] [table]

With no arguments a fresh sample database (one partial unique index and one
expression unique index over ordinary rows) is built in a temporary file,
audited and left in place so the report can be re-checked by hand. The
reviewed database is never modified: every enforcement probe is rolled back.
"""

from __future__ import annotations

import os
import sys
import tempfile

from sqlite_utils import Database

from .audit import (
    build_sample_database,
    collect_index_evidence,
    render_brief,
    render_full_report,
)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv:
        db_path = argv[0]
        table = argv[1] if len(argv) > 1 else None
        db = Database(db_path)
        if table is None:
            tables = [name for name in db.table_names() if db[name].exists()]
            if len(tables) != 1:
                raise SystemExit(
                    "Database has multiple tables; pass a table name: "
                    f"{tables}"
                )
            table = tables[0]
        created = False
    else:
        handle, db_path = tempfile.mkstemp(prefix="case-review-", suffix=".db")
        os.close(handle)
        db = build_sample_database(Database(db_path))
        table = "case_records"
        created = True

    print(f"# Auditing database: {db_path} (table: {table})")
    if created:
        print("# Sample database built for demonstration; probes roll back every write.")
    print()
    print(render_brief(db, table))
    print()
    evidence = collect_index_evidence(db, table)
    print(render_full_report(evidence))
    print()
    print(
        "# Re-check independently with: sqlite-utils indexes "
        f"{db_path} {table}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
