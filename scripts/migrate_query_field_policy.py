#!/usr/bin/env python3
"""
Local migration routine for per-saved-query public field rules.

Thin entry point around ``datasette.query_field_migration``. Run the full
acceptance scenario (two local queries sharing an output column name but
reading different sources; upgrade the partner query; verify the outbound
file, rollback and the internal query's read columns):

    .venv/bin/python scripts/migrate_query_field_policy.py scenario \
        --workdir query-migration-evidence

The same stage functions (validate_candidate / enable_candidate /
rollback_query / trace_query_stage) are importable from
``datasette.query_field_migration`` for use against an existing Datasette
instance.
"""

from datasette.query_field_migration import main

if __name__ == "__main__":
    raise SystemExit(main())
