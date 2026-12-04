.. _query_field_migration:

Per-query field-rule migration
===============================

Saved queries are not all used the same way: some stay internal (audit,
legacy callers) and some are exported and shared with partners. When the
field rules change - for example a column that used to be exported is now
classified as restricted and a different real source field is approved for
external use - the upgrade has to happen **one saved query at a time**.

The local migration routine in ``datasette/query_field_migration.py`` does
this without confusing queries that share a display name or that expose the
same output column alias while reading different tables and columns.

Identity, real sources and authorized output
--------------------------------------------

Every stage is bound to three things:

- **Query identity** - the stored-query key ``(database_name, name)`` from the
  ``queries`` table. The human-facing ``title`` is only a display label:
  several existing queries can share one title (the scenario uses the shared
  title ``客户联系清单`` for three queries).
- **Real source fields** - the ``(database, table, column)`` reads observed by
  SQLite's authorizer while compiling (``datasette.utils.sql_analysis``) and,
  for the evidence trail, while actually executing the query with a read
  authorizer. An output alias such as ``contact`` is never treated as the
  source.
- **Authorized output at that moment** - the ordered output columns, the
  output-to-source rule contract, the observed source fields and a SHA-256
  fingerprint of the real exported CSV bytes are stored as an immutable
  ledger version.

The ledger tables (``qfm_query_versions``, ``qfm_migration_events`` and
``qfm_read_evidence``) are created in Datasette's internal database. Inspect
them with::

    .venv/bin/python -m datasette.query_field_migration ledger \
        --workdir query-migration-evidence

The three stages
----------------

1. **Candidate validation** - :func:`datasette.query_field_migration.validate_candidate`
   checks that the candidate SQL is a read-only ``SELECT``, that every
   declared output column is produced, that every declared real source is
   actually read, that external outputs only bind ``public``-classified
   sources, and that none of the retired (forbidden) source fields are read.
   A candidate that keeps reading the old restricted column, or that switches
   an external output onto another query's internal source, is rejected.
2. **Enable** - :func:`datasette.query_field_migration.enable_candidate`
   snapshots the current authorized version as ``baseline``, updates only the
   matching ``(database, name)`` row, fetches the real
   ``/<database>/<query>.csv`` export through Datasette's ASGI client and
   records the new ``enabled`` version with the output fingerprint.
3. **Rollback** - :func:`datasette.query_field_migration.rollback_query`
   restores the latest ``baseline`` snapshot for that exact identity,
   re-exports the file and verifies the fingerprint and observed sources
   match the earlier authorized output.

The other queries - in particular the intranet audit query that happens to
expose a same-named ``contact`` column from ``internal_staff.work_email`` -
are never updated by these calls.

Running the acceptance scenario
-------------------------------

The routine ships a self-contained local scenario that seeds two (plus one
legacy) local SQLite queries with colliding column names from different
sources, upgrades only the partner-facing query, and collects the acceptance
evidence::

    .venv/bin/python scripts/migrate_query_field_policy.py scenario \
        --workdir query-migration-evidence

The work directory contains:

- ``data/crm.db`` - the local business database;
- ``internal.db`` - the persistent Datasette internal database with the
  ``queries`` rows and the ``qfm_*`` ledger;
- ``exports/partner-01-baseline.csv``,
  ``exports/partner-02-upgraded.csv`` and
  ``exports/partner-03-rollback.csv`` - the actual outbound files; the
  rollback file is byte-identical to the baseline;
- ``exports/internal-01-baseline.csv``,
  ``internal-02-after-enable.csv`` and
  ``internal-03-after-rollback.csv`` - the intranet query's real exports at
  the three points;
- ``traces/internal-read-columns-compared.json`` - the columns the intranet
  query actually reads at baseline, after enable and after rollback;
- ``reports/candidate-01-validation.json``,
  ``candidate-02-source-mismatch-rejected.json``,
  ``candidate-03-cross-source-rejected.json``,
  ``enable-result.json`` and ``rollback-result.json``;
- ``evidence.json`` - every check, artifact fingerprint and ledger summary.

The same flow is covered by ``tests/test_query_field_migration.py``::

    .venv/bin/python -m pytest -q -o addopts= \
        tests/test_query_field_migration.py --asyncio-mode=auto

Using the API against an existing Datasette instance
-----------------------------------------------------

The stage functions take a running ``Datasette`` instance and operate on its
stored queries. A minimal candidate looks like::

    from datasette.query_field_migration import (
        MigrationCandidate, OutputFieldRule, SourceField,
        validate_candidate, enable_candidate, rollback_query,
        export_query_csv, trace_query_stage,
    )

    candidate = MigrationCandidate(
        database="crm",
        name="partner-contact-export",
        sql="SELECT id, partner_name AS contact_name, "
            "public_email AS contact FROM partner_contacts ORDER BY id",
        fields=[
            OutputFieldRule("id", SourceField("crm", "partner_contacts", "id")),
            OutputFieldRule(
                "contact",
                SourceField("crm", "partner_contacts", "public_email"),
                scope="external",
                classification="public",
            ),
        ],
        forbidden_sources=[
            SourceField("crm", "partner_contacts", "private_email")
        ],
        actor="migration-operator",
        reason="External contact column now uses the approved public source",
    )

    report = await validate_candidate(ds, candidate)
    if not report.ok:
        raise SystemExit(report.issues)

    await snapshot_current_version(
        ds, database="crm", name="partner-contact-export",
        phase="baseline", rules=old_rules, actor="migration-operator",
        output_path="out/partner-before.csv",
    )
    await enable_candidate(
        ds, candidate, report=report,
        export_path="out/partner-upgraded.csv",
    )
    # ... later, if the partner release needs to be withdrawn:
    await rollback_query(
        ds, "crm", "partner-contact-export",
        export_path="out/partner-rollback.csv",
    )

For the untouched intranet query, capture execution-time read evidence around
each change::

    await trace_query_stage(
        ds, "crm", "internal-audit-contact", "after-enable",
        export_path="out/internal-after-enable.csv",
        actor={"id": "internal-audit-bot"},
        change_ref="enable:partner-contact-export",
    )

Because every write is keyed by ``(database, name)`` and every report records
the observed source fields, upgrading or rolling back the partner query
cannot migrate or revert the same-display-name internal query.
