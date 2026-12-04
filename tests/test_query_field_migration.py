"""
Acceptance tests for the per-query saved-query field-rule migration routine.

This mirrors FB-20261205-WORK-58423: two local saved queries share one
display name and expose a same-named ``contact`` column backed by different
real source fields. Only the partner-facing query is upgraded first. The
acceptance evidence is the real outbound CSV files, the rolled-back public
export, and the columns the other intranet query actually reads during both
changes (enable and rollback).
"""

import csv
import hashlib
import json
from pathlib import Path

import pytest

from datasette.app import Datasette
from datasette.query_field_migration import (
    INTERNAL_QUERY,
    PARTNER_QUERY,
    QueryMigrationError,
    SourceField,
    MigrationCandidate,
    OutputFieldRule,
    main as migration_main,
    prepare_scenario_workdir,
    run_local_migration_scenario,
    seed_demo_database,
    validate_candidate,
)


def _read_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.reader(handle))
    return rows[0], rows[1:]


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


EXPECTED_INTERNAL_READS = {
    ("crm", "internal_staff", "id"),
    ("crm", "internal_staff", "staff_name"),
    ("crm", "internal_staff", "work_email"),
}


async def test_full_migration_scenario_acceptance(tmp_path):
    workdir = tmp_path / "migration"
    evidence = await run_local_migration_scenario(workdir)

    # The routine's own invariant report must be fully green.
    assert evidence["ok"] is True
    assert evidence["checks"], "scenario should record acceptance checks"
    assert all(check["ok"] for check in evidence["checks"])

    evidence_path = workdir / "evidence.json"
    assert evidence_path.is_file()
    on_disk = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert on_disk["ok"] is True

    exports = workdir / "exports"

    # Actual outbound file: baseline public version reads the restricted source.
    before_header, before_rows = _read_csv(exports / "partner-01-baseline.csv")
    assert before_header == ["id", "contact_name", "contact"]
    assert [row[2] for row in before_rows] == [
        "acme.confidential@partner.example",
        "beta.confidential@partner.example",
    ]

    # Actual outbound file after upgrading only the partner query: same output
    # column name, values now from the approved public source field.
    up_header, up_rows = _read_csv(exports / "partner-02-upgraded.csv")
    assert up_header == before_header
    assert [row[2] for row in up_rows] == [
        "acme.public@partner.example",
        "beta.public@partner.example",
    ]
    upgraded_text = (exports / "partner-02-upgraded.csv").read_text(encoding="utf-8")
    assert "confidential@partner.example" not in upgraded_text

    # Rollback of the public version restores the exact baseline outbound file.
    rollback_bytes = (exports / "partner-03-rollback.csv").read_bytes()
    baseline_bytes = (exports / "partner-01-baseline.csv").read_bytes()
    assert rollback_bytes == baseline_bytes
    rb_header, rb_rows = _read_csv(exports / "partner-03-rollback.csv")
    assert rb_header == before_header
    assert rb_rows == before_rows

    # The other intranet query keeps serving its own source columns through
    # both changes, and its real exported file is unchanged at every stage.
    internal_hashes = []
    for filename in (
        "internal-01-baseline.csv",
        "internal-02-after-enable.csv",
        "internal-03-after-rollback.csv",
    ):
        header, rows = _read_csv(exports / filename)
        assert header == ["id", "staff_name", "contact"]
        assert [row[2] for row in rows] == [
            "lin.audit@internal.example",
            "zhou.compliance@internal.example",
        ]
        internal_hashes.append(_sha256(exports / filename))
    assert len(set(internal_hashes)) == 1

    # The execution-time read trace is the concrete "columns actually read"
    # evidence requested by the acceptance criteria.
    traces = json.loads(
        (workdir / "traces" / "internal-read-columns-compared.json").read_text(
            encoding="utf-8"
        )
    )
    for stage in (
        "internal-baseline",
        "internal-after-enable",
        "internal-after-rollback",
    ):
        read_keys = {
            (field["database"], field["table"], field["column"])
            for field in traces[stage]["read_fields"]
        }
        assert read_keys == EXPECTED_INTERNAL_READS
        assert traces[stage]["output_columns"] == ["id", "staff_name", "contact"]

    # The ledger binds every stage to the exact query identity. Only the
    # partner query has baseline/enabled/rollback versions; the internal and
    # legacy queries keep their single baseline snapshot.
    ledger = evidence["ledger"]
    assert [version["phase"] for version in ledger["partner"]] == [
        "baseline",
        "enabled",
        "rollback",
    ]
    assert [version["phase"] for version in ledger["internal"]] == ["baseline"]
    assert [version["phase"] for version in ledger["legacy"]] == ["baseline"]

    # Both deliberately mis-bound candidates were rejected at validation.
    assert (
        workdir / "reports" / "candidate-02-source-mismatch-rejected.json"
    ).is_file()
    assert (workdir / "reports" / "candidate-03-cross-source-rejected.json").is_file()
    mismatch = json.loads(
        (workdir / "reports" / "candidate-02-source-mismatch-rejected.json").read_text()
    )
    assert mismatch["ok"] is False
    cross = json.loads(
        (workdir / "reports" / "candidate-03-cross-source-rejected.json").read_text()
    )
    assert cross["ok"] is False

    # The three queries share one display title but have distinct identities.
    identities = evidence["shared_display_name_identities"]
    assert len(identities) == 3
    assert {item["name"] for item in identities} == {
        PARTNER_QUERY,
        INTERNAL_QUERY,
        "legacy-call-contact",
    }
    assert all(item["title"] == "客户联系清单" for item in identities)


def test_cli_scenario_command(tmp_path, capsys):
    workdir = tmp_path / "cli-evidence"
    exit_code = migration_main(["scenario", "--workdir", str(workdir)])
    assert exit_code == 0
    assert (workdir / "evidence.json").is_file()
    output = capsys.readouterr().out
    assert "PASS" in output
    assert "partner-contact-export" in output


async def test_validate_unknown_query_identity_raises(tmp_path):
    paths = prepare_scenario_workdir(tmp_path / "ds")
    seed_demo_database(paths["crm_db"])
    ds = Datasette(
        [str(paths["crm_db"])],
        internal=str(paths["internal_db"]),
        secret="test-secret",
    )
    try:
        await ds.invoke_startup()
        candidate = MigrationCandidate(
            database="crm",
            name="ghost-query",
            sql="SELECT 1 AS contact",
            fields=[
                OutputFieldRule(
                    output="contact",
                    source=SourceField("crm", "partner_contacts", "id"),
                )
            ],
        )
        with pytest.raises(QueryMigrationError, match="Stored query not found"):
            await validate_candidate(ds, candidate)
    finally:
        ds.close()


async def test_candidate_validation_binds_real_sources_not_alias(tmp_path):
    """A same-named output alias backed by the wrong real source is rejected."""
    paths = prepare_scenario_workdir(tmp_path / "ds")
    seed_demo_database(paths["crm_db"])
    ds = Datasette(
        [str(paths["crm_db"])],
        internal=str(paths["internal_db"]),
        secret="test-secret",
    )
    try:
        await ds.invoke_startup()
        await ds.add_query(
            "crm",
            PARTNER_QUERY,
            "SELECT id, partner_name AS contact_name, private_email AS contact "
            "FROM partner_contacts ORDER BY id",
            title="客户联系清单",
            source="user",
        )
        # Rule claims ``contact`` is the public_email source, but the SQL still
        # reads private_email (and declares private_email forbidden).
        candidate = MigrationCandidate(
            database="crm",
            name=PARTNER_QUERY,
            sql="SELECT id, partner_name AS contact_name, private_email AS contact "
            "FROM partner_contacts ORDER BY id",
            fields=[
                OutputFieldRule("id", SourceField("crm", "partner_contacts", "id")),
                OutputFieldRule(
                    "contact_name",
                    SourceField("crm", "partner_contacts", "partner_name"),
                ),
                OutputFieldRule(
                    "contact",
                    SourceField("crm", "partner_contacts", "public_email"),
                    scope="external",
                    classification="public",
                ),
            ],
            forbidden_sources=[SourceField("crm", "partner_contacts", "private_email")],
        )
        report = await validate_candidate(ds, candidate)
        assert report.ok is False
        assert any("public_email" in issue for issue in report.issues)
        assert any("private_email" in issue for issue in report.issues)

        # The correctly bound candidate validates and its observed sources are
        # the upgraded real fields only.
        good = MigrationCandidate(
            database="crm",
            name=PARTNER_QUERY,
            sql="SELECT id, partner_name AS contact_name, public_email AS contact "
            "FROM partner_contacts ORDER BY id",
            fields=[
                OutputFieldRule("id", SourceField("crm", "partner_contacts", "id")),
                OutputFieldRule(
                    "contact_name",
                    SourceField("crm", "partner_contacts", "partner_name"),
                ),
                OutputFieldRule(
                    "contact",
                    SourceField("crm", "partner_contacts", "public_email"),
                    scope="external",
                    classification="public",
                ),
            ],
            forbidden_sources=[SourceField("crm", "partner_contacts", "private_email")],
        )
        good_report = await validate_candidate(ds, good)
        assert good_report.ok is True, good_report.issues
        observed = {
            (item["table"], item["column"]) for item in good_report.observed_sources
        }
        assert ("partner_contacts", "public_email") in observed
        assert ("partner_contacts", "private_email") not in observed
    finally:
        ds.close()
