"""Tests for the opt-in batch import receipt."""

import json

import pytest
from click.testing import CliRunner

from sqlite_utils import Database, ImportReceipt, cli
from sqlite_utils.db import (
    RECEIPT_DUPLICATE,
    RECEIPT_INSERTED,
    RECEIPT_PENDING,
    RECEIPT_REJECTED,
    RECEIPT_SKIPPED,
    RECEIPT_UNVERIFIED,
    RECEIPT_UPDATED,
)


@pytest.fixture
def constrained_db():
    db = Database(memory=True)
    db.executescript(
        """
        CREATE TABLE t (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            batch_key TEXT UNIQUE
        );
        """
    )
    return db


@pytest.fixture
def constrained_path(tmp_path):
    db_path = str(tmp_path / "t.db")
    db = Database(db_path)
    db.executescript(
        """
        CREATE TABLE t (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            batch_key TEXT UNIQUE
        );
        """
    )
    db.close()
    return db_path


def _records():
    return [
        {"id": 1, "name": "first", "batch_key": "a"},
        {"id": 2, "name": "second", "batch_key": "b"},
        {"id": 3, "name": "middle starts ok", "batch_key": "c"},
        {"id": 4, "name": "middle breaks", "batch_key": "c"},
        {"id": 5, "name": "third one", "batch_key": "e"},
        {"id": 6, "name": "third two", "batch_key": "f"},
    ]


def _middle_fixed(records):
    """Same input identity and order, with the failing row's value corrected."""
    return [
        dict(record) if record["id"] != 4 else {**record, "batch_key": "d"}
        for record in records
    ]


def test_receipt_default_batch_size_unchanged(constrained_db):
    # insert_all() keeps its original "raise on error" behavior
    with pytest.raises(Exception, match="UNIQUE constraint failed"):
        constrained_db["t"].insert_all(_records(), pk="id", batch_size=2)
    assert [row["id"] for row in constrained_db["t"].rows] == [1, 2]


def test_receipt_splits_approved_written_and_committed(constrained_db):
    receipt = constrained_db["t"].insert_all_with_receipt(
        _records(), pk="id", batch_size=2
    )
    assert isinstance(receipt, ImportReceipt)
    # First batch committed; later batches were rolled back or never attempted
    assert receipt.counts() == {
        RECEIPT_INSERTED: 2,
        RECEIPT_UPDATED: 0,
        RECEIPT_DUPLICATE: 0,
        RECEIPT_REJECTED: 1,
        RECEIPT_PENDING: 3,
        RECEIPT_SKIPPED: 0,
        RECEIPT_UNVERIFIED: 0,
    }
    first, second, third = receipt.batches
    assert first.committed is True
    assert first.approved == first.written == first.confirmed == 2
    assert first.keys == ((0, 1), (1, 2))
    assert second.committed is False
    assert second.approved == 2
    assert second.written == second.confirmed == 0
    assert second.pending == (2,)
    assert second.rejected == (3,)
    assert third.committed is False
    assert third.approved == third.written == third.confirmed == 0


def test_receipt_middle_start_approved_row_is_pending_not_written(constrained_db):
    receipt = constrained_db["t"].insert_all_with_receipt(
        _records(), pk="id", batch_size=2
    )
    # Record 2 is the approved row at the start of the failing batch
    assert receipt.rows[2] == RECEIPT_PENDING
    assert 2 in receipt.retry
    assert 3 not in [row["id"] for row in constrained_db["t"].rows]


def test_receipt_retry_same_input_points_at_real_rows(constrained_db):
    first = constrained_db["t"].insert_all_with_receipt(
        _records(), pk="id", batch_size=2
    )
    assert first.committed == [0, 1]

    second = constrained_db["t"].insert_all_with_receipt(
        _middle_fixed(_records()), pk="id", batch_size=2
    )
    assert second.rows == [
        RECEIPT_DUPLICATE,
        RECEIPT_DUPLICATE,
        RECEIPT_INSERTED,
        RECEIPT_INSERTED,
        RECEIPT_INSERTED,
        RECEIPT_INSERTED,
    ]
    assert second.duplicates == [0, 1]
    # Re-sent first batch resolves to the rows that were actually stored
    for index, key in second.batches[0].keys:
        assert constrained_db["t"].get(key)["id"] == key
    assert [row["id"] for row in constrained_db["t"].rows_where(order_by="id")] == [
        1,
        2,
        3,
        4,
        5,
        6,
    ]


def test_receipt_column_policy_excludes_without_writing():
    db = Database(memory=True)
    receipt = db["t"].insert_all_with_receipt(
        [
            {"id": 1, "name": "ok"},
            {"id": 2, "name": "ok", "private": "nope"},
            {"id": 3, "name": "ok"},
        ],
        pk="id",
        batch_size=2,
        column_policy=["id", "name"],
    )
    assert receipt.rows == [RECEIPT_INSERTED, RECEIPT_SKIPPED, RECEIPT_INSERTED]
    assert receipt.excluded == [1]
    assert [row["id"] for row in db["t"].rows] == [1, 3]
    assert db["t"].columns_dict == {"id": int, "name": str}


def test_receipt_skipped_only_batch_does_not_create_table():
    db = Database(memory=True)
    receipt = db["t"].insert_all_with_receipt(
        [{"id": 1, "name": "ok", "private": "nope"}],
        pk="id",
        column_policy=["id", "name"],
    )
    assert receipt.rows == [RECEIPT_SKIPPED]
    assert receipt.excluded == [0]
    assert receipt.batches[0].committed is True
    assert receipt.batches[0].written == 0
    assert not db["t"].exists()


@pytest.mark.parametrize("with_json", [False, True])
def test_cli_receipt_prints_summary(constrained_path, tmp_path, with_json):
    args = [
        "insert",
        constrained_path,
        "t",
        "-",
        "--pk",
        "id",
        "--batch-size",
        "2",
        "--receipt",
    ]
    receipt_path = str(tmp_path / "receipt.json")
    if with_json:
        args += ["--receipt-json", receipt_path]
    result = CliRunner().invoke(cli.cli, args, input=json.dumps(_records()))
    assert result.exit_code == 1
    assert (
        "batch 1 records 0-1: approved=2 written=2 confirmed=2 committed"
        in result.output
    )
    assert (
        "batch 2 records 2-3: approved=2 written=0 confirmed=0 rolled back"
        in result.output
    )
    assert "pending retry" in result.output
    rows = list(Database(constrained_path)["t"].rows)
    assert rows == [
        {"id": 1, "name": "first", "batch_key": "a"},
        {"id": 2, "name": "second", "batch_key": "b"},
    ]
    if with_json:
        payload = json.loads(open(receipt_path).read())
        assert payload["counts"]["pending"] == 3
        assert payload["committed"] == [0, 1]
        assert payload["batches"][0]["keys"] == [
            {"index": 0, "key": 1},
            {"index": 1, "key": 2},
        ]
        assert payload["batches"][1]["committed"] is False


def test_cli_receipt_can_exclude_by_column(tmp_path):
    db_path = str(tmp_path / "t.db")
    rows = [
        {"id": 1, "name": "ok"},
        {"id": 2, "name": "hidden", "secret": "x"},
        {"id": 3, "name": "ok"},
    ]
    result = CliRunner().invoke(
        cli.cli,
        [
            "insert",
            db_path,
            "t",
            "-",
            "--pk",
            "id",
            "--receipt",
            "--approved-column",
            "id",
            "--approved-column",
            "name",
        ],
        input=json.dumps(rows),
    )
    assert result.exit_code == 0, result.output
    assert "excluded: [1]" in result.output
    assert [row["id"] for row in Database(db_path)["t"].rows] == [1, 3]


def test_receipt_retry_reports_pending_and_rejected_counts():
    db = Database(memory=True)
    db.executescript(
        "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT NOT NULL, "
        "batch_key TEXT UNIQUE)"
    )
    receipt = db["t"].insert_all_with_receipt(_records(), pk="id", batch_size=2)
    assert receipt.complete is False
    assert receipt.error == "UNIQUE constraint failed: t.batch_key"
    payload = receipt.as_dict()
    assert payload["complete"] is False
    assert payload["rejected"] == [3]
    assert payload["retry"] == [2, 4, 5]
    assert payload["batches"][1]["error"] == "UNIQUE constraint failed: t.batch_key"


def test_receipt_requires_primary_key():
    db = Database(memory=True)
    with pytest.raises(Exception, match="requires a primary key"):
        db["t"].insert_all_with_receipt([{"name": "Azi"}])


def test_receipt_new_table_created_after_skipped_batch():
    db = Database(memory=True)
    receipt = db["t"].insert_all_with_receipt(
        [
            {"id": 1, "name": "skip", "secret": "x"},
            {"id": 2, "name": "ok"},
        ],
        pk="id",
        batch_size=1,
        column_policy=["id", "name"],
    )
    assert receipt.rows == [RECEIPT_SKIPPED, RECEIPT_INSERTED]
    assert db["t"].columns_dict == {"id": int, "name": str}
    assert [row["id"] for row in db["t"].rows] == [2]


def test_receipt_rows_duplicating_earlier_batch_are_duplicates(constrained_db):
    constrained_db["t"].insert_all(
        [
            {"id": 1, "name": "first", "batch_key": "a"},
            {"id": 2, "name": "second", "batch_key": "b"},
        ],
        pk="id",
    )
    receipt = constrained_db["t"].insert_all_with_receipt(
        [
            {"id": 1, "name": "repeat first", "batch_key": "c"},
            {"id": 2, "name": "repeat second", "batch_key": "d"},
        ],
        pk="id",
        batch_size=2,
    )
    assert receipt.rows == [RECEIPT_DUPLICATE, RECEIPT_DUPLICATE]
    assert receipt.batches[0].written == 0
    assert [key for _, key in receipt.batches[0].keys] == [1, 2]


def test_receipt_upsert_marks_updated_rows(constrained_db):
    constrained_db["t"].insert({"id": 1, "name": "old", "batch_key": "a"}, pk="id")
    receipt = constrained_db["t"].insert_all_with_receipt(
        [{"id": 1, "name": "new", "batch_key": "a"}],
        pk="id",
        upsert=True,
        batch_size=1,
    )
    assert receipt.rows == [RECEIPT_UPDATED]
    assert receipt.batches[0].written == receipt.batches[0].confirmed == 1
    assert constrained_db["t"].get(1)["name"] == "new"


def test_cli_receipt_json_to_stdout_is_pure_json(constrained_path):
    result = CliRunner().invoke(
        cli.cli,
        [
            "insert",
            constrained_path,
            "t",
            "-",
            "--pk",
            "id",
            "--batch-size",
            "2",
            "--receipt-json",
            "-",
        ],
        input=json.dumps(_records()),
    )
    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["rows"][:2] == [RECEIPT_INSERTED, RECEIPT_INSERTED]
    assert payload["batches"][1]["committed"] is False
