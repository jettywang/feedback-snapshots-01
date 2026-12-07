"""
On-demand provenance for two same-named legacy XLS archives.

The forensics team receives two workbooks that share a file name and a sheet
name.  One lives at a local path; the other arrives as delivered bytes.  In
the path archive the shared sheet sits at directory index 0, while in the
bytes archive it sits at index 1.

These tests pin down the three recorded statuses (listed, actually loaded and
unfulfilled), prove that evidence distinguishes the two origins, and check that
a signed-off record can never be replaced by the same-named sheet in the other
workbook or by a failed request.
"""

import hashlib
import os

import pytest

import xlrd
from xlrd.provenance import (
    LISTED, LOADED, UNFULFILLED, ORIGIN_BYTES, ORIGIN_PATH,
)

from .helpers import from_sample

PATH_ARCHIVE = from_sample(os.path.join(
    "provenance", "path_archive", "ledger.xls",
))
BYTES_ARCHIVE = from_sample(os.path.join(
    "provenance", "bytes_archive", "ledger.xls",
))
# The two archives intentionally share the leaf name "ledger.xls".
SHEET_NAME = "Ledger"


@pytest.fixture
def path_book():
    book = xlrd.open_workbook(PATH_ARCHIVE, on_demand=True)
    yield book
    book.release_resources()


@pytest.fixture
def bytes_book():
    with open(BYTES_ARCHIVE, "rb") as handle:
        delivered = handle.read()
    book = xlrd.open_workbook(file_contents=delivered, on_demand=True)
    yield book
    book.release_resources()


def digest_of(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


class TestOrigins:
    def test_path_archive_origin(self, path_book):
        origin = path_book.provenance().origin
        assert origin.kind == ORIGIN_PATH
        assert origin.path == os.path.abspath(PATH_ARCHIVE)
        assert origin.digest == digest_of(PATH_ARCHIVE)
        assert origin.origin_id.startswith("path!sha256:")
        assert origin.size == os.path.getsize(PATH_ARCHIVE)

    def test_bytes_archive_origin(self, bytes_book):
        origin = bytes_book.provenance().origin
        assert origin.kind == ORIGIN_BYTES
        assert origin.path is None
        assert origin.digest == digest_of(BYTES_ARCHIVE)
        assert origin.origin_id.startswith("bytes!sha256:")

    def test_same_named_archives_have_distinct_origin_ids(
        self, path_book, bytes_book,
    ):
        path_origin = path_book.provenance().origin
        bytes_origin = bytes_book.provenance().origin
        assert os.path.basename(path_origin.path) == "ledger.xls"
        assert path_origin.digest != bytes_origin.digest
        assert path_origin.origin_id != bytes_origin.origin_id


class TestThreeStatuses:
    def test_directory_is_listed_before_any_load(self, path_book):
        ledger = path_book.provenance()
        assert ledger.nsheets == 3
        assert [receipt.name for receipt in ledger.receipts()] == [
            "Ledger", "Alpha", "Notes",
        ]
        assert all(receipt.status == LISTED for receipt in ledger.receipts())
        assert all(not receipt.loaded for receipt in ledger.receipts())
        assert ledger.requests() == []

    def test_successful_request_signs_off_loaded_receipt(self, path_book):
        ledger = path_book.provenance()
        sheet = path_book.sheet_by_index(0)
        receipt = ledger.receipt(0)
        assert receipt.status == LOADED
        assert receipt.loaded is True
        assert sheet.provenance_receipt is receipt
        request = ledger.requests()[0]
        assert request.status == LOADED
        assert request.held_before is False
        assert request.resolved_index == 0
        assert request.resolved_name == SHEET_NAME

    def test_missing_index_is_unfulfilled_and_changes_nothing(
        self, path_book,
    ):
        ledger = path_book.provenance()
        # Sign off a real record first so we can prove the failure leaves it
        # alone.
        path_book.sheet_by_index(0)
        signed = ledger.receipt(0)

        with pytest.raises(IndexError):
            path_book.sheet_by_index(99)

        failures = ledger.unfulfilled_requests()
        assert len(failures) == 1
        failure = failures[0]
        assert failure.status == UNFULFILLED
        assert failure.entry_point == "index"
        assert failure.selector == 99
        assert failure.resolved_index is None
        assert failure.resolved_name is None
        # The failed request neither replaced nor downgraded the receipt.
        assert ledger.receipt(0) is signed
        assert ledger.status_of(0) == LOADED
        assert ledger.is_loaded(0) is True

    def test_unknown_name_is_unfulfilled(self, path_book):
        ledger = path_book.provenance()
        with pytest.raises(xlrd.XLRDError):
            path_book.sheet_by_name("Does Not Exist")
        failure = ledger.unfulfilled_requests()[0]
        assert failure.status == UNFULFILLED
        assert failure.entry_point == "name"
        assert failure.selector == "Does Not Exist"
        assert all(receipt.status == LISTED for receipt in ledger.receipts())

    def test_request_after_resource_release_is_unfulfilled(self):
        book = xlrd.open_workbook(PATH_ARCHIVE, on_demand=True)
        ledger = book.provenance()
        book.release_resources()

        with pytest.raises(xlrd.XLRDError):
            book.sheet_by_index(1)

        failure = ledger.unfulfilled_requests()[0]
        assert failure.status == UNFULFILLED
        assert failure.resolved_index is None
        # The directory receipts were never signed off.
        assert all(receipt.status == LISTED for receipt in ledger.receipts())


class TestUnloadAndReload:
    def test_unload_keeps_signed_off_status(self, path_book):
        ledger = path_book.provenance()
        path_book.sheet_by_name(SHEET_NAME)
        assert ledger.status_of(0) == LOADED

        path_book.unload_sheet(SHEET_NAME)

        receipt = ledger.receipt(0)
        # The in-memory copy is gone, but the signed-off evidence survives.
        assert receipt.loaded is False
        assert receipt.status == LOADED
        assert path_book.sheet_loaded(0) is False

    def test_reload_from_other_entry_records_second_materialisation(
        self, path_book,
    ):
        ledger = path_book.provenance()
        first = path_book.sheet_by_index(0)
        path_book.unload_sheet(0)

        # Re-enter through the name entry point of the *same* workbook.
        reloaded = path_book.sheet_by_name(SHEET_NAME)

        receipt = ledger.receipt(0)
        assert receipt.status == LOADED
        assert receipt.load_count == 2
        assert receipt.loaded is True
        assert reloaded.cell_value(0, 0) == first.cell_value(0, 0)
        requests = ledger.requests()
        assert [request.entry_point for request in requests] == [
            "index", "name",
        ]
        reload_request = requests[-1]
        assert reload_request.held_before is False
        assert reload_request.resolved_index == 0
        assert reload_request.origin_id == ledger.origin_id


class TestSameNameDifferentPositions:
    def test_shared_name_sits_at_different_indices(
        self, path_book, bytes_book,
    ):
        path_ledger = path_book.provenance()
        bytes_ledger = bytes_book.provenance()
        assert path_ledger.resolve_name(SHEET_NAME).index == 0
        assert bytes_ledger.resolve_name(SHEET_NAME).index == 1

    def test_name_selection_matches_directory_position_and_digest(
        self, path_book, bytes_book,
    ):
        path_sheet = path_book.sheet_by_name(SHEET_NAME)
        bytes_sheet = bytes_book.sheet_by_name(SHEET_NAME)

        path_receipt = path_sheet.provenance_receipt
        bytes_receipt = bytes_sheet.provenance_receipt

        # Each result is bound to its own directory position.
        assert path_receipt.index == 0
        assert bytes_receipt.index == 1
        # Each result carries the digest of its own original archive.
        assert path_receipt.origin.digest == digest_of(PATH_ARCHIVE)
        assert bytes_receipt.origin.digest == digest_of(BYTES_ARCHIVE)
        assert (
            path_receipt.origin.origin_id
            != bytes_receipt.origin.origin_id
        )
        # Business data confirms which archive actually supplied the bytes.
        assert path_sheet.cell_value(0, 0) == "A-Ledger-A1"
        assert bytes_sheet.cell_value(0, 0) == "B-Ledger-A1"

    def test_index_selection_matches_directory_position_and_digest(
        self, path_book, bytes_book,
    ):
        path_sheet = path_book.sheet_by_index(0)
        bytes_sheet = bytes_book.sheet_by_index(1)

        assert path_sheet.name == bytes_sheet.name == SHEET_NAME
        assert path_sheet.provenance_receipt.origin.kind == ORIGIN_PATH
        assert bytes_sheet.provenance_receipt.origin.kind == ORIGIN_BYTES
        assert path_sheet.cell_value(1, 0) == "A-Ledger-A2"
        assert bytes_sheet.cell_value(2, 0) == "B-Ledger-A3"

    def test_other_workbook_cannot_replace_signed_off_record(
        self, path_book, bytes_book,
    ):
        path_ledger = path_book.provenance()
        bytes_ledger = bytes_book.provenance()
        path_sheet = path_book.sheet_by_name(SHEET_NAME)
        signed_origin = path_sheet.provenance_receipt.origin.origin_id

        # Touching the same-named sheet in the second workbook must not mutate
        # the first workbook's already signed-off receipt.
        bytes_book.sheet_by_name(SHEET_NAME)

        path_receipt = path_ledger.receipt(0)
        assert path_receipt.status == LOADED
        assert path_receipt.origin.origin_id == signed_origin
        assert path_receipt.origin.kind == ORIGIN_PATH
        assert path_ledger.requests()[0].origin_id == signed_origin
        # And the second ledger independently records its own origin.
        assert bytes_ledger.receipt(1).origin.kind == ORIGIN_BYTES
        assert bytes_ledger.requests()[0].origin_id == bytes_ledger.origin_id


class TestEvidenceAttachment:
    def test_sheet_carries_evidence_snapshot(self, path_book):
        sheet = path_book.sheet_by_index(0)
        evidence = sheet.provenance_receipt.as_evidence()
        assert evidence["index"] == 0
        assert evidence["name"] == SHEET_NAME
        assert evidence["status"] == LOADED
        assert evidence["origin"]["kind"] == ORIGIN_PATH
        assert evidence["origin"]["digest"] == digest_of(PATH_ARCHIVE)

    def test_ledger_snapshot_is_json_serialisable(self, path_book):
        import json
        path_book.sheet_by_index(0)
        path_book.unload_sheet(0)
        with pytest.raises(IndexError):
            path_book.sheet_by_index(7)
        snapshot = path_book.provenance().as_evidence()
        encoded = json.dumps(snapshot)
        decoded = json.loads(encoded)
        assert decoded["origin"]["kind"] == ORIGIN_PATH
        assert [entry["status"] for entry in decoded["directory"]] == [
            LOADED, LISTED, LISTED,
        ]
        assert decoded["requests"][-1]["status"] == UNFULFILLED

    def test_request_sequence_is_stable_and_append_only(self, path_book):
        ledger = path_book.provenance()
        path_book.sheet_by_index(1)
        path_book.sheet_by_index(1)
        with pytest.raises(IndexError):
            path_book.sheet_by_index(-9)
        requests = ledger.requests()
        assert [request.sequence for request in requests] == [0, 1, 2]
        statuses = [request.status for request in requests]
        assert statuses == [LOADED, LOADED, UNFULFILLED]
        # The successful reuse records held_before=True; the fresh load and
        # the failure do not pretend otherwise.
        assert requests[0].held_before is False
        assert requests[1].held_before is True

    def test_negative_index_resolves_from_end(self, path_book):
        ledger = path_book.provenance()
        sheet = path_book.sheet_by_index(-1)
        assert sheet.name == "Notes"
        request = ledger.requests()[0]
        assert request.selector == -1
        assert request.resolved_index == 2
        assert request.status == LOADED
