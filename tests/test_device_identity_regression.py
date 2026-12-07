"""Lightweight regression for the device-report stable identity switch.

Device reports land in SQLite via ``upsert_all``. The set of identity fields
registered as the table primary key is the only thing that decides whether an
incoming row continues an existing identity or becomes a new one.

Two registered rules are exercised:

* ``legacy`` - ``(device_id,)`` only, so the same device in different
  environments collides into one row (the old, ambiguous rule).
* ``current`` - ``(device_id, environment)``, giving each approved environment
  its own identity.

Everything here uses synthetic, compliant fixture data and the identity
fields are declared explicitly in the rule registry rather than being
inferred from column order.
"""

import pytest

from sqlite_utils import Database
from sqlite_utils.db import PrimaryKeyRequired

REPORTS_TABLE = "device_reports"
ARCHIVE_TABLE = "import_archive"
LEGACY_RULE = "legacy"
CURRENT_RULE = "current"

# Explicitly registered identity fields, in primary key declaration order.
IDENTITY_RULES = {
    LEGACY_RULE: ("device_id",),
    CURRENT_RULE: ("device_id", "environment"),
}

LEGACY_ROWS = [
    # Rows left behind by the old rule: environment was not part of identity.
    {"device_id": "D-100", "environment": "staging", "hostname": "host-100",
     "firmware": "1.0.0", "report_note": "legacy import"},
    {"device_id": "D-200", "environment": "production", "hostname": "host-200",
     "firmware": "1.0.0", "report_note": "legacy import"},
]

BASE_IMPORT = [
    {"device_id": "D-100", "environment": "staging", "hostname": "host-100",
     "firmware": "1.0.0", "report_note": "scheduled collection"},
    {"device_id": "D-200", "environment": "production", "hostname": "host-200",
     "firmware": "1.0.0", "report_note": "scheduled collection"},
    {"device_id": "D-300", "environment": "staging", "hostname": "host-300",
     "firmware": "2.1.0", "report_note": "scheduled collection"},
    # Same device_id as D-300 but a different approved environment: under the
    # current rule this is a separate identity, under legacy it would collide.
    {"device_id": "D-300", "environment": "production", "hostname": "host-300p",
     "firmware": "2.1.0", "report_note": "scheduled collection"},
]


def make_staging_db(path):
    """File-backed staging database with rule registry and archive table."""
    db = Database(path)
    db["identity_rule_registry"].insert_all(
        [
            {"rule_name": LEGACY_RULE, "identity_fields": ",".join(IDENTITY_RULES[LEGACY_RULE])},
            {"rule_name": CURRENT_RULE, "identity_fields": ",".join(IDENTITY_RULES[CURRENT_RULE])},
        ],
        pk="rule_name",
    )
    db.create_table(
        ARCHIVE_TABLE,
        {
            "archive_ref": str,
            "rule_name": str,
            "round": int,
            "identity_key": str,
            "outcome": str,
        },
        pk="archive_ref",
    )
    # Table carrying rows produced by the old single-column rule.
    db[REPORTS_TABLE].insert_all(LEGACY_ROWS, pk=IDENTITY_RULES[LEGACY_RULE])
    return db


def registered_pk(db, rule_name):
    row = db["identity_rule_registry"].get(rule_name)
    return tuple(row["identity_fields"].split(","))


def identity_key(record, pk):
    """Key shaped like pks_and_rows_where: scalar for a single pk column."""
    key = tuple(record[field] for field in pk)
    return key[0] if len(key) == 1 else key


def import_reports(db, rule_name, round_no, records):
    """Idempotent import of one batch under a registered identity rule.

    The same archive_ref is derived from (round, identity key) so a repeated
    import of the same logical data reuses one archive entry instead of
    minting a new one.
    """
    pk = registered_pk(db, rule_name)
    table = db[REPORTS_TABLE]
    existing_keys = {key for key, _ in table.pks_and_rows_where()}
    results = []
    with db.atomic():
        table.upsert_all(records, pk=pk, alter=True)
        for record in records:
            identity_value = identity_key(record, pk)
            identity_key_text = "|".join(str(record[field]) for field in pk)
            archive_ref = f"r{round_no}:{rule_name}:{identity_key_text}"
            outcome = "continued" if identity_value in existing_keys else "new_identity"
            db[ARCHIVE_TABLE].upsert(
                {
                    "archive_ref": archive_ref,
                    "rule_name": rule_name,
                    "round": round_no,
                    "identity_key": identity_key_text,
                    "outcome": outcome,
                },
                pk="archive_ref",
            )
            results.append((identity_value, outcome, archive_ref))
    return results


def classify_identities(db, rule_name, records):
    """Return (continued, new) identity key tuples for an incoming batch."""
    pk = registered_pk(db, rule_name)
    table = db[REPORTS_TABLE]
    existing = {key for key, _ in table.pks_and_rows_where()}
    continued, new = set(), set()
    for record in records:
        key = identity_key(record, pk)
        (continued if key in existing else new).add(key)
    return continued, new


def with_shuffled_keys_and_notes(records, note_suffix):
    """Same logical data: reordered keys and report_note-only changes."""
    shuffled = []
    for record in records:
        items = list(record.items())
        items.reverse()
        new_record = dict(items)
        new_record["report_note"] = f"{new_record['report_note']} {note_suffix}"
        shuffled.append(new_record)
    return shuffled


@pytest.fixture
def staging_db(tmp_path):
    return make_staging_db(str(tmp_path / "staging.db"))


def test_legacy_rows_findable_under_original_rule(staging_db):
    table = staging_db[REPORTS_TABLE]
    assert table.pks == list(IDENTITY_RULES[LEGACY_RULE])
    for row in LEGACY_ROWS:
        assert table.get(row["device_id"])["hostname"] == row["hostname"]


def test_round_one_resend_same_data_continues_identities(staging_db):
    table = staging_db[REPORTS_TABLE]
    before = table.count
    before_keys = {key for key, _ in table.pks_and_rows_where()}

    # Reorder dict keys and only touch report_note: identity must be unchanged.
    resent = with_shuffled_keys_and_notes(BASE_IMPORT, "round1")
    results = import_reports(staging_db, LEGACY_RULE, 1, resent)

    assert table.pks == list(IDENTITY_RULES[LEGACY_RULE])
    # Legacy rule cannot separate environments, so D-300 staging/production
    # collide on device_id and never produce a fourth row.
    assert table.count == before + 1
    after_keys = {key for key, _ in table.pks_and_rows_where()}
    assert before_keys <= after_keys
    assert {outcome for _, outcome, _ in results} == {"continued", "new_identity"}
    assert [ref for _, outcome, ref in results if outcome == "continued"]
    archive = staging_db[ARCHIVE_TABLE]
    # One archive entry per legacy identity: the two D-300 environments share
    # one ref because device_id alone is the registered key.
    distinct_refs = {ref for _, _, ref in results}
    assert archive.count == len(distinct_refs)
    # Re-importing the identical batch keeps stable archive refs and row count.
    import_reports(staging_db, LEGACY_RULE, 1, resent)
    assert archive.count == len(distinct_refs)
    assert table.count == before + 1


def test_round_two_ordinary_field_update_keeps_identity(staging_db):
    table = staging_db[REPORTS_TABLE]
    import_reports(staging_db, LEGACY_RULE, 1, BASE_IMPORT)
    keys_after_round_one = {key for key, _ in table.pks_and_rows_where()}
    count_after_round_one = table.count

    updated = [
        dict(record, firmware="9.9.9", report_note="firmware refresh")
        for record in BASE_IMPORT
    ]
    results = import_reports(staging_db, LEGACY_RULE, 2, updated)

    assert table.count == count_after_round_one
    assert {key for key, _ in table.pks_and_rows_where()} == keys_after_round_one
    assert all(outcome == "continued" for _, outcome, _ in results)
    # Ordinary column actually changed while the identity row was reused.
    assert table.get("D-100")["firmware"] == "9.9.9"
    archive_refs = {row["archive_ref"] for row in staging_db[ARCHIVE_TABLE].rows}
    assert all(ref in archive_refs for _, _, ref in results)


def test_round_three_alternate_key_splits_environment_attributions(tmp_path):
    # Fresh staging table registered with the alternate, environment-aware rule.
    db = Database(str(tmp_path / "staging_v2.db"))
    db.create_table(
        REPORTS_TABLE,
        {
            "device_id": str,
            "environment": str,
            "hostname": str,
            "firmware": str,
            "report_note": str,
        },
        pk=list(IDENTITY_RULES[CURRENT_RULE]),
    )
    db.create_table(
        ARCHIVE_TABLE,
        {
            "archive_ref": str,
            "rule_name": str,
            "round": int,
            "identity_key": str,
            "outcome": str,
        },
        pk="archive_ref",
    )
    db["identity_rule_registry"].insert_all(
        [{"rule_name": CURRENT_RULE,
          "identity_fields": ",".join(IDENTITY_RULES[CURRENT_RULE])}],
        pk="rule_name",
    )
    table = db[REPORTS_TABLE]
    results = import_reports(db, CURRENT_RULE, 3, BASE_IMPORT)

    assert table.pks == list(IDENTITY_RULES[CURRENT_RULE])
    # Both environment attributions of D-300 now exist as distinct identities.
    assert table.count == len(BASE_IMPORT)
    staging_row = table.get(("D-300", "staging"))
    production_row = table.get(("D-300", "production"))
    assert staging_row["hostname"] != production_row["hostname"]
    identities = {key for key, _, _ in results}
    assert ("D-300", "staging") in identities
    assert ("D-300", "production") in identities
    assert all(outcome == "new_identity" for _, outcome, _ in results)
    # Archive references are unique per composite identity.
    refs = [ref for _, _, ref in results]
    assert len(refs) == len(set(refs))


def test_failed_import_rolls_back_and_legacy_rule_still_finds_rows(staging_db):
    table = staging_db[REPORTS_TABLE]
    snapshot = list(table.rows)
    count_before = table.count
    archive_before = staging_db[ARCHIVE_TABLE].count

    bad_batch = [
        dict(BASE_IMPORT[0], report_note="valid first record"),
        # NULL identity field: upsert cannot resolve a conflict, must abort.
        {"device_id": None, "environment": "staging", "hostname": "ghost"},
    ]
    with pytest.raises(PrimaryKeyRequired):
        import_reports(staging_db, LEGACY_RULE, 9, bad_batch)

    # Transaction rolled back: no partial rows and no archive entries.
    assert table.count == count_before
    assert staging_db[ARCHIVE_TABLE].count == archive_before
    assert list(table.rows) == snapshot
    # Old rows remain reachable under the original single-column rule.
    for row in LEGACY_ROWS:
        assert table.get(row["device_id"])["report_note"] == row["report_note"]


def test_rule_switch_classifies_continued_vs_new_identities(staging_db):
    # Under the legacy rule D-100 staging already exists; everything else in
    # the environment-aware batch is a new identity.
    continued, new = classify_identities(staging_db, CURRENT_RULE, BASE_IMPORT)
    assert ("D-100", "staging") not in continued
    # Legacy table holds device_id only, so no composite key can match yet.
    assert continued == set()
    assert ("D-300", "staging") in new and ("D-300", "production") in new

    # After switching the table to the current rule and seeding one shared key.
    staging_db.conn.execute(
        "ALTER TABLE device_reports RENAME TO device_reports_legacy"
    )
    staging_db.create_table(
        REPORTS_TABLE,
        {
            "device_id": str,
            "environment": str,
            "hostname": str,
            "firmware": str,
            "report_note": str,
        },
        pk=list(IDENTITY_RULES[CURRENT_RULE]),
    )
    staging_db[REPORTS_TABLE].insert(
        dict(LEGACY_ROWS[0]), pk=list(IDENTITY_RULES[CURRENT_RULE])
    )
    continued, new = classify_identities(staging_db, CURRENT_RULE, BASE_IMPORT)
    assert continued == {("D-100", "staging")}
    assert ("D-300", "staging") in new
    # The legacy rows are still queryable through the original rule table.
    legacy_table = staging_db["device_reports_legacy"]
    assert legacy_table.pks == list(IDENTITY_RULES[LEGACY_RULE])
    assert legacy_table.get("D-200")["hostname"] == "host-200"


def test_actual_primary_key_matches_registry_declaration(staging_db):
    # Independent check via PRAGMA rather than the library's pks property.
    pragma_rows = staging_db.execute(
        f"PRAGMA table_info({REPORTS_TABLE})"
    ).fetchall()
    declared = [row[1] for row in pragma_rows if row[5]]
    assert declared == list(IDENTITY_RULES[LEGACY_RULE])
    # Column order in a re-shuffled record must not change identity resolution.
    import_reports(staging_db, LEGACY_RULE, 1, with_shuffled_keys_and_notes(BASE_IMPORT, "x"))
    pragma_rows = staging_db.execute(
        f"PRAGMA table_info({REPORTS_TABLE})"
    ).fetchall()
    assert [row[1] for row in pragma_rows if row[5]] == declared
