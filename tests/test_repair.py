#!/usr/bin/env python
import hashlib
import os
import shutil
import tempfile
import unittest
from io import BytesIO

import pytest

import pdfplumber
from pdfplumber.repair import (
    RecordingRepairer,
    RepairDenied,
    RepairError,
    RepairOutcome,
    RepairRecord,
    RepairRequest,
    source_digest,
)

HERE = os.path.abspath(os.path.dirname(__file__))

# Two small PDFs that pdfplumber can read without any external program.
DIRECT_PDF = os.path.join(HERE, "pdfs/hello_structure.pdf")
REPAIR_PDF = os.path.join(HERE, "pdfs/page-boxes-example.pdf")


class RestorationRepairer:
    """Test double: restores a known-good copy instead of running Ghostscript."""

    name = "restoration-double"

    def __init__(self, good_bytes):
        self.good_bytes = good_bytes
        self.calls = 0

    def repair(self, source, password=None, setting="default"):
        self.calls += 1
        return BytesIO(self.good_bytes)


class FailingRepairer:
    """Test double that aborts mid-run, before producing any repaired bytes."""

    name = "failing-double"

    def __init__(self):
        self.calls = 0

    def repair(self, source, password=None, setting="default"):
        self.calls += 1
        raise RuntimeError("substitute repair aborted mid-run")


def malformed_copy(path, fraction=3):
    data = open(path, "rb").read()
    return BytesIO(data[: len(data) // fraction])


class Test(unittest.TestCase):
    def test_from_issue_932(self):
        path = os.path.join(HERE, "pdfs/malformed-from-issue-932.pdf")
        with pdfplumber.open(path) as pdf:
            page = pdf.pages[0]
            char = page.chars[0]
            assert char["bottom"] > page.height

        with pdfplumber.open(path, repair=True) as pdf:
            page = pdf.pages[0]
            char = page.chars[0]
            assert char["bottom"] < page.height

        with pdfplumber.repair(path) as repaired:
            with pdfplumber.open(repaired) as pdf:
                page = pdf.pages[0]
                char = page.chars[0]
                assert char["bottom"] < page.height

    def test_other_repair_inputs(self):
        path = os.path.join(HERE, "pdfs/malformed-from-issue-932.pdf")
        with pdfplumber.open(open(path, "rb"), repair=True) as pdf:
            page = pdf.pages[0]
            char = page.chars[0]
            assert char["bottom"] < page.height

    def test_bad_repair_path(self):
        path = os.path.join(HERE, "pdfs/abc.xyz")

        with pytest.raises(Exception):
            with pdfplumber.open(path, repair=True):
                pass

    def test_repair_to_file(self):
        path = os.path.join(HERE, "pdfs/malformed-from-issue-932.pdf")
        with tempfile.NamedTemporaryFile("wb") as out:
            pdfplumber.repair(path, outfile=out.name)
            with pdfplumber.open(out.name) as pdf:
                page = pdf.pages[0]
                char = page.chars[0]
                assert char["bottom"] < page.height

    def test_repair_setting(self):
        path = os.path.join(HERE, "pdfs/malformed-from-issue-932.pdf")
        with tempfile.NamedTemporaryFile("wb") as out:
            pdfplumber.repair(path, outfile=out.name)

        with tempfile.NamedTemporaryFile("wb") as out:
            pdfplumber.repair(path, outfile=out.name, setting="prepress")

    def test_repair_password(self):
        path = os.path.join(HERE, "pdfs/password-example.pdf")
        with pdfplumber.open(path, repair=True, password="test") as pdf:
            assert len(pdf.pages[0].chars)

    def test_repair_custom_path(self):
        path = os.path.join(HERE, "pdfs/malformed-from-issue-932.pdf")
        with pdfplumber.open(path, repair=True, gs_path=shutil.which("gs")) as pdf:
            assert len(pdf.pages[0].chars)


class TestExplicitRepairAdmission(unittest.TestCase):
    """Forensic repair admission: applications and outcomes stay visible."""

    def setUp(self):
        self.good_direct = open(DIRECT_PDF, "rb").read()
        self.good_repair = open(REPAIR_PDF, "rb").read()

    def test_readable_pdf_needs_no_repair(self):
        repairer = RestorationRepairer(self.good_direct)
        with pdfplumber.open(
            DIRECT_PDF, repairer=repairer, approve_repair=lambda r: True
        ) as pdf:
            assert pdf.source_kind == "original"
            assert pdf.pages[0].extract_text().startswith("Hello")
            # No external repair program is invoked for readable documents.
            assert repairer.calls == 0
            assert pdf.repair_records == []
            assert pdf.source_digest_value == hashlib.sha256(
                self.good_direct
            ).hexdigest()
            assert "Read from: original copy" in pdf.source_summary()

    def test_approved_repair_is_recorded_and_marked_as_repaired(self):
        broken = malformed_copy(REPAIR_PDF)
        original_digest = hashlib.sha256(broken.getvalue()).hexdigest()
        repairer = RestorationRepairer(self.good_repair)
        seen_requests = []

        def approve(request):
            assert isinstance(request, RepairRequest)
            assert request.source_digest == original_digest
            assert request.repairer == "restoration-double"
            assert "direct parsing failed" in request.reason
            seen_requests.append(request)
            return True

        with pdfplumber.open(
            broken, repairer=repairer, approve_repair=approve
        ) as pdf:
            assert repairer.calls == 1
            assert len(seen_requests) == 1
            assert pdf.source_kind == "repaired"
            # The original bytes stay checkable even though we read a copy.
            assert pdf.source_digest_value == original_digest
            assert len(pdf.repair_records) == 1
            record = pdf.repair_records[0]
            assert isinstance(record, RepairRecord)
            assert record.status == "approved"
            assert isinstance(record.outcome, RepairOutcome)
            assert record.outcome.repaired_digest == hashlib.sha256(
                self.good_repair
            ).hexdigest()
            assert record.outcome.repaired_size == len(self.good_repair)
            # The repaired copy is what actually got parsed.
            assert len(pdf.pages[0].chars) == 28
            summary = pdf.source_summary()
            assert "Read from: repaired copy" in summary
            assert "REQUEST:" in summary and "OUTCOME:" in summary

    def test_unapproved_repair_is_denied_fail_closed(self):
        for kwargs in (
            {"approve_repair": lambda r: False},
            {},  # no approver at all
        ):
            with pytest.raises(RepairDenied) as exc_info:
                pdfplumber.open(
                    malformed_copy(REPAIR_PDF),
                    repairer=RestorationRepairer(self.good_repair),
                    **kwargs,
                )
            record = exc_info.value.record
            assert record.status == "denied"
            assert record.outcome.repaired_digest is None
            assert "original" in record.outcome.available_information
            assert "REQUEST:" in record.summary()

    def test_substitute_repairer_failure_reports_partial_information(self):
        repairer = FailingRepairer()
        broken = malformed_copy(REPAIR_PDF)
        original_digest = hashlib.sha256(broken.getvalue()).hexdigest()

        with pytest.raises(RepairError) as exc_info:
            pdfplumber.open(
                broken, repairer=repairer, approve_repair=lambda r: True
            )
        assert repairer.calls == 1
        message = str(exc_info.value)
        assert "status: failed" in message
        assert "substitute repair aborted mid-run" in message
        # The failed outcome still states exactly what remains available.
        assert "No repaired document was produced" in message
        # The full original digest remains checkable via the structured record.
        assert (
            exc_info.value.record.outcome.source_digest == original_digest
        )
        assert original_digest[:12] in message

    def test_approver_error_fails_closed(self):
        def broken_approver(request):
            raise RuntimeError("approval callback crashed")

        with pytest.raises(RepairDenied) as exc_info:
            pdfplumber.open(
                malformed_copy(REPAIR_PDF),
                repairer=RestorationRepairer(self.good_repair),
                approve_repair=broken_approver,
            )
        assert exc_info.value.record.status == "denied"

    def test_recording_repairer_candidate_can_be_read_later(self):
        recording = RecordingRepairer(
            RestorationRepairer(self.good_direct), approver=lambda r: True
        )
        record = recording.request_repair(
            BytesIO(self.good_direct), reason="forensic review"
        )
        assert record.status == "approved"
        assert len(recording.records) == 1
        # The caller decides whether to continue with the admitted candidate.
        with pdfplumber.open(record.repaired_stream) as pdf:
            assert pdf.pages[0].extract_text().startswith("Hello")

        denied = RecordingRepairer(RestorationRepairer(self.good_direct))
        record_denied = denied.request_repair(BytesIO(self.good_direct))
        assert record_denied.status == "denied"
        assert record_denied.repaired_stream is None

    def test_digest_helper_restores_stream_position(self):
        stream = BytesIO(self.good_repair)
        stream.seek(7)
        digest = source_digest(stream)
        assert stream.tell() == 7
        assert digest == hashlib.sha256(self.good_repair).hexdigest()

    def test_repairer_and_legacy_flag_are_mutually_exclusive(self):
        with pytest.raises(TypeError):
            pdfplumber.open(
                DIRECT_PDF,
                repair=True,
                repairer=RestorationRepairer(self.good_direct),
            )
        with pytest.raises(TypeError):
            pdfplumber.open(DIRECT_PDF, approve_repair=lambda r: True)

    def test_original_file_on_disk_is_never_modified(self):
        path = REPAIR_PDF
        before = hashlib.sha256(open(path, "rb").read()).hexdigest()
        with open(path, "rb") as fp:
            with pdfplumber.open(
                fp,
                repairer=RestorationRepairer(self.good_repair),
                approve_repair=lambda r: True,
            ) as pdf:
                assert pdf.source_kind == "original"
        assert hashlib.sha256(open(path, "rb").read()).hexdigest() == before
