# -*- coding: utf-8 -*-
"""Acceptance tests for decision-driven revision publication.

Covers the three downstream exits named in the task:

* public HTML (``mammoth.convert_to_html`` on the resolved public DOCX);
* the actual full-text index material (``mammoth.extract_raw_text``);
* image callbacks and the derived links produced from them.

The synthetic scenario shares one image part between an approved
reference and a withheld revision, and also includes ordinary text and a
rejected deletion paragraph.  A separate builder covers anonymous
(identity-less) revisions.
"""

import hashlib
import io
import os
import subprocess
import sys
import zipfile
from types import SimpleNamespace

import pytest

import mammoth
from mammoth import revisions
from mammoth.revisions import (
    ACTION_DROP_MARKER,
    ACTION_REMOVE,
    ACTION_REMOVE_ROW,
    ACTION_RESTORE,
    ACTION_UNWRAP,
    InvalidRevisionDecisionError,
    UnknownRevisionIdentityError,
    normalize_decision,
    publish_revision_view,
    resolve_document_xml,
)

from .revision_scenario import (
    AFTER_DELETION_TEXT,
    APPROVED_IMAGE_ALT,
    APPROVED_INSERT_TEXT,
    DECISIONS,
    HELD_INLINE_TEXT,
    HELD_ROW_TEXT,
    OPEN_TEXT,
    PENDING_SHARED_IMAGE_ALT,
    RESTORED_DELETION_TEXT,
    SECRET_IMAGE_ALT,
    TABLE_OPEN_TEXT,
    UNKNOWN_IDENTITY_TEXT,
    REV_APPROVED_IMAGE,
    REV_APPROVED_TEXT,
    REV_PENDING_INLINE,
    REV_PENDING_ROW,
    REV_PENDING_SHARED_IMAGE,
    REV_REJECTED_DELETION_MARK,
    REV_REJECTED_DELETION_TEXT,
    build_anonymous_revision_docx,
    build_revision_scenario,
)


def _link_converter(link_log):
    """Platform-style image callback that emits derived asset links."""

    @mammoth.images.img_element
    def convert_image(image):
        with image.open() as stream:
            data = stream.read()
        digest = hashlib.sha256(data).hexdigest()[:16]
        extension = mammoth.images.image_filename_extension(image) or "bin"
        src = "/public/assets/{0}.{1}".format(digest, extension)
        link_log.append({
            "alt_text": image.alt_text,
            "src": src,
            "sha256": hashlib.sha256(data).hexdigest(),
        })
        return {"src": src}

    return convert_image


@pytest.fixture(name="scenario")
def _fixture_scenario():
    return build_revision_scenario()


@pytest.fixture(name="published")
def _fixture_published(scenario):
    link_log = []
    result = publish_revision_view(
        io.BytesIO(scenario.docx_bytes),
        scenario.decisions,
        convert_image=_link_converter(link_log),
    )
    return SimpleNamespace(
        scenario=scenario,
        result=result,
        link_log=link_log,
    )


class RevisionPublicationTests(object):
    def test_revisions_are_catalogued_with_identity_scope_and_action(self, published):
        records = {
            record.revision_id: record
            for record in published.result.report.revisions
        }

        assert set(records) == set(DECISIONS)
        assert records[REV_APPROVED_TEXT].decision == "approved"
        assert records[REV_APPROVED_TEXT].scope == "container"
        assert records[REV_APPROVED_TEXT].action == ACTION_UNWRAP

        assert records[REV_APPROVED_IMAGE].action == ACTION_UNWRAP
        assert records[REV_PENDING_SHARED_IMAGE].decision == "pending"
        assert records[REV_PENDING_SHARED_IMAGE].action == ACTION_REMOVE
        assert records[REV_PENDING_INLINE].action == ACTION_REMOVE
        assert records[REV_PENDING_ROW].action == ACTION_REMOVE

        assert records[REV_REJECTED_DELETION_TEXT].scope == "container"
        assert records[REV_REJECTED_DELETION_TEXT].family == "delete"
        assert records[REV_REJECTED_DELETION_TEXT].action == ACTION_RESTORE

        mark = records[REV_REJECTED_DELETION_MARK]
        assert mark.scope == "paragraph-mark"
        assert mark.family == "delete"
        assert mark.action == ACTION_DROP_MARKER

        assert published.result.report.unresolved == []

    def test_public_html_has_no_held_material_but_keeps_approved_and_restored(
        self, published
    ):
        html = published.result.public_html

        for held_term in (
            HELD_INLINE_TEXT,
            HELD_ROW_TEXT,
            SECRET_IMAGE_ALT,
            PENDING_SHARED_IMAGE_ALT,
            "GAMMA-HELD-INLINE-003",
            "EPSILON-HELD-ROW-005",
            "SECRET-IMAGE-ALT-009",
        ):
            assert held_term not in html, "held term leaked into public HTML: {0}".format(
                held_term
            )

        for public_term in (
            OPEN_TEXT,
            APPROVED_INSERT_TEXT,
            APPROVED_IMAGE_ALT,
            TABLE_OPEN_TEXT,
            RESTORED_DELETION_TEXT,
            AFTER_DELETION_TEXT,
            "ALPHA-OPEN-001",
            "BETA-APPROVED-INSERT-002",
            "DELTA-TABLE-OPEN-004",
            "ZETA-RESTORED-DELETION-006",
            "ETA-AFTER-DELETION-007",
        ):
            assert public_term in html, "expected public term missing from HTML: {0}".format(
                public_term
            )

        # The rejected deletion is restored as its own paragraph, and the
        # following ordinary paragraph stays separate.
        assert (
            "<p>{0}</p><p>{1}</p>".format(
                RESTORED_DELETION_TEXT, AFTER_DELETION_TEXT
            )
            in html
        )

        # The pending wrapped table row (with its description and image) is
        # gone; the ordinary table row remains as the only row.
        assert html.count("<tr>") == 1
        assert "<table><tr><td><p>{0}</p></td></tr></table>".format(
            TABLE_OPEN_TEXT
        ) in html

    def test_public_index_is_the_real_raw_text_view_with_same_visibility(
        self, published
    ):
        index_text = published.result.public_index_text

        for held_term in (
            HELD_INLINE_TEXT,
            HELD_ROW_TEXT,
            SECRET_IMAGE_ALT,
            PENDING_SHARED_IMAGE_ALT,
            "GAMMA-HELD-INLINE-003",
            "EPSILON-HELD-ROW-005",
        ):
            assert held_term not in index_text, (
                "held term leaked into index material: {0}".format(held_term)
            )

        for public_term in (
            OPEN_TEXT,
            APPROVED_INSERT_TEXT,
            TABLE_OPEN_TEXT,
            RESTORED_DELETION_TEXT,
            AFTER_DELETION_TEXT,
            "ALPHA-OPEN-001",
            "BETA-APPROVED-INSERT-002",
            "DELTA-TABLE-OPEN-004",
            "ZETA-RESTORED-DELETION-006",
            "ETA-AFTER-DELETION-007",
        ):
            assert public_term in index_text, (
                "expected term missing from index material: {0}".format(public_term)
            )

        # Dropping the rejected paragraph-mark marker preserves the paragraph
        # boundary in the raw-text index.
        assert "{0}\n\n{1}".format(
            RESTORED_DELETION_TEXT, AFTER_DELETION_TEXT
        ) in index_text

        # The index exit must be exactly what Mammoth's raw-text accessor
        # produces from the published package.
        assert mammoth.extract_raw_text(
            io.BytesIO(published.result.public_docx)
        ).value == index_text

    def test_image_callbacks_and_derived_links_only_cover_visible_references(
        self, published
    ):
        scenario = published.scenario
        result = published.result
        link_log = published.link_log

        # Exactly one image callback survives: the approved reference to the
        # shared image.  The pending reference to the same part and the
        # secret-only image are never converted.
        assert len(result.image_calls) == 1
        callback = result.image_calls[0]
        assert callback.sha256 == scenario.shared_sha256
        assert callback.content_type == "image/png"
        assert callback.alt_text == APPROVED_IMAGE_ALT

        assert len(link_log) == 1
        link_entry = link_log[0]
        assert link_entry["sha256"] == scenario.shared_sha256
        assert link_entry["src"].startswith("/public/assets/")
        assert link_entry["src"].endswith(".png")
        assert link_entry["src"] in result.public_html

        assert all(call.sha256 != scenario.secret_sha256 for call in result.image_calls)
        assert all(entry["sha256"] != scenario.secret_sha256 for entry in link_log)
        assert "secret-only" not in result.public_html

        references = {
            reference.relationship_id: reference
            for reference in result.report.image_references
        }
        assert references["rIdSharedApproved"].media_path == "word/media/shared.png"
        assert references["rIdSharedApproved"].visible_in_public is True
        assert references["rIdSharedPending"].media_path == "word/media/shared.png"
        assert references["rIdSharedPending"].visible_in_public is False
        assert references["rIdSecretImg"].media_path == "word/media/secret-only.png"
        assert references["rIdSecretImg"].visible_in_public is False
        assert (
            references["rIdSharedApproved"].media_sha256
            == scenario.shared_sha256
            == references["rIdSharedPending"].media_sha256
        )

        # The shared part is still present in the public package (relationships
        # and media are never rewritten by filename), and the secret part is
        # retained internally even though no public reference reaches it.
        public_zip = zipfile.ZipFile(io.BytesIO(result.public_docx))
        assert public_zip.read("word/media/shared.png") == scenario.shared_png
        assert public_zip.read("word/media/secret-only.png") == scenario.secret_png
        assert public_zip.read("word/_rels/document.xml.rels") == zipfile.ZipFile(
            io.BytesIO(scenario.docx_bytes)
        ).read("word/_rels/document.xml.rels")

        # The public HTML contains exactly one <img>, the shared approved one.
        assert result.public_html.count("<img") == 1
        assert scenario.shared_sha256[:16] in result.public_html

    def test_unknown_revision_identity_blocks_automatic_publication(self, scenario):
        anonymous_docx = build_anonymous_revision_docx()
        with pytest.raises(UnknownRevisionIdentityError) as excinfo:
            publish_revision_view(io.BytesIO(anonymous_docx), DECISIONS)
        unresolved = excinfo.value.unresolved
        assert len(unresolved) == 1
        assert unresolved[0].revision_id is None
        assert unresolved[0].scope == "container"

        # An id that exists in the markup but has no review decision is also
        # unresolved and blocks publication.
        missing_decision = {
            revision_id: decision
            for revision_id, decision in DECISIONS.items()
            if revision_id != REV_PENDING_INLINE
        }
        with pytest.raises(UnknownRevisionIdentityError) as excinfo:
            publish_revision_view(io.BytesIO(scenario.docx_bytes), missing_decision)
        unresolved_ids = [record.revision_id for record in excinfo.value.unresolved]
        assert REV_PENDING_INLINE in unresolved_ids

    def test_unsafe_preview_withholds_unidentified_revision_content(self):
        result = publish_revision_view(
            io.BytesIO(build_anonymous_revision_docx()),
            DECISIONS,
            strict_identity=False,
        )
        assert UNKNOWN_IDENTITY_TEXT not in result.public_html
        assert UNKNOWN_IDENTITY_TEXT not in result.public_index_text
        assert result.report.unresolved

    def test_unrecognised_decision_value_is_rejected(self, scenario):
        decisions = dict(DECISIONS)
        decisions[REV_APPROVED_TEXT] = "maybe-later"
        with pytest.raises(InvalidRevisionDecisionError):
            publish_revision_view(io.BytesIO(scenario.docx_bytes), decisions)

    def test_internal_artifacts_retain_original_revisions_and_conversion(
        self, published
    ):
        scenario = published.scenario
        result = published.result

        assert result.internal.source_sha256 == hashlib.sha256(
            scenario.docx_bytes
        ).hexdigest()
        assert result.internal.document_xml_sha256 == hashlib.sha256(
            zipfile.ZipFile(io.BytesIO(scenario.docx_bytes)).read(
                "word/document.xml"
            )
        ).hexdigest()

        # The retained internal HTML is the independent baseline Mammoth
        # conversion of the untouched document, including all revisions.
        baseline_html = mammoth.convert_to_html(
            io.BytesIO(scenario.docx_bytes)
        ).value
        assert result.internal.html == baseline_html
        for held_term in (
            HELD_INLINE_TEXT,
            HELD_ROW_TEXT,
            SECRET_IMAGE_ALT,
            PENDING_SHARED_IMAGE_ALT,
            APPROVED_IMAGE_ALT,
        ):
            assert held_term in result.internal.html

        baseline_index = mammoth.extract_raw_text(
            io.BytesIO(scenario.docx_bytes)
        ).value
        assert result.internal.index_text == baseline_index
        assert HELD_INLINE_TEXT in result.internal.index_text
        assert HELD_ROW_TEXT in result.internal.index_text

        # Internal image callbacks cover every reference: the shared image is
        # opened twice (two references) and the secret image once.
        internal_hashes = sorted(call.sha256 for call in result.internal.image_calls)
        assert internal_hashes == sorted([
            scenario.shared_sha256,
            scenario.shared_sha256,
            scenario.secret_sha256,
        ])

        # The original package bytes still contain every revision id and the
        # restored deletion text inside its w:delText markup.
        original_zip = zipfile.ZipFile(io.BytesIO(scenario.docx_bytes))
        original_document_xml = original_zip.read("word/document.xml").decode("utf-8")
        for revision_id in DECISIONS:
            assert 'w:id="{0}"'.format(revision_id) in original_document_xml
        assert RESTORED_DELETION_TEXT in original_document_xml
        assert "<w:delText" in original_document_xml

        # The public package is a separate artifact: only document.xml differs
        # from the original package; every other part is byte-identical.
        public_zip = zipfile.ZipFile(io.BytesIO(result.public_docx))
        assert set(original_zip.namelist()) == set(public_zip.namelist())
        changed_entries = [
            name
            for name in original_zip.namelist()
            if original_zip.read(name) != public_zip.read(name)
        ]
        assert changed_entries == ["word/document.xml"]

    def test_public_html_is_produced_from_the_public_package(self, published):
        # Re-running the stock HTML exit on the published package with the
        # default data-URI converter yields the same markup apart from the
        # platform-derived image src.
        stock_html = mammoth.convert_to_html(
            io.BytesIO(published.result.public_docx)
        ).value
        assert RESTORED_DELETION_TEXT in stock_html
        assert HELD_ROW_TEXT not in stock_html
        assert HELD_INLINE_TEXT not in stock_html
        assert stock_html.count("<img") == 1


class RevisionResolutionUnitTests(object):
    def _resolve(self, body_xml, decisions, strict_identity=True):
        document_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body>{0}</w:body></w:document>"
        ).format(body_xml)
        resolved, records, unresolved = resolve_document_xml(
            document_xml, decisions, strict_identity=strict_identity
        )
        return resolved.decode("utf-8"), records, unresolved

    def test_approved_insertion_wrapper_is_unwrapped(self):
        resolved, records, unresolved = self._resolve(
            '<w:p><w:ins w:id="i1" w:author="a">'
            '<w:r><w:t>INSERTED-KEEP</w:t></w:r></w:ins></w:p>',
            {"i1": "approved"},
        )
        assert "<w:t>INSERTED-KEEP</w:t>" in resolved
        assert "<w:ins" not in resolved
        assert records[0].action == ACTION_UNWRAP
        assert unresolved == []

    def test_rejected_deletion_restores_del_text_as_t(self):
        resolved, records, _ = self._resolve(
            '<w:p><w:del w:id="d1">'
            '<w:r><w:delText>DELETED-RESTORED</w:delText></w:r></w:del></w:p>',
            {"d1": "rejected"},
        )
        assert "DELETED-RESTORED" in resolved
        assert "<w:t" in resolved
        assert "w:delText" not in resolved
        assert records[0].action == ACTION_RESTORE

    def test_approved_deletion_removes_container(self):
        resolved, _, _ = self._resolve(
            '<w:p><w:del w:id="d1">'
            '<w:r><w:delText>DELETED-GONE</w:delText></w:r></w:del></w:p>',
            {"d1": "approved"},
        )
        assert "DELETED-GONE" not in resolved
        assert "<w:del" not in resolved

    def test_pending_insertion_is_withheld(self):
        resolved, _, _ = self._resolve(
            '<w:p><w:ins w:id="i1">'
            '<w:r><w:t>PENDING-GONE</w:t></w:r></w:ins></w:p>',
            {"i1": "pending"},
        )
        assert "PENDING-GONE" not in resolved

    def test_anonymous_revision_is_unresolved(self):
        _, records, unresolved = self._resolve(
            '<w:p><w:ins w:author="mystery">'
            '<w:r><w:t>ANONYMOUS</w:t></w:r></w:ins></w:p>',
            {},
            strict_identity=False,
        )
        assert len(unresolved) == 1
        assert unresolved[0].revision_id is None
        assert records[0].decision is None


class TableRowRevisionTests(object):
    def _publish_table_docx(self, row_xml, decisions):
        document_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:tbl>"
            '<w:tblPr><w:tblW w:w="0" w:type="auto"/></w:tblPr>'
            '<w:tblGrid><w:gridCol w:w="4000"/></w:tblGrid>'
            "{row}"
            "</w:tbl></w:body></w:document>"
        ).format(row=row_xml)
        docx_bytes = _build_minimal_docx(document_xml)
        return publish_revision_view(io.BytesIO(docx_bytes), decisions)

    def test_deleted_row_marker_approved_keeps_native_deletion(self):
        row = (
            "<w:tr><w:trPr><w:del w:id=\"row-del\"/></w:trPr>"
            '<w:tc><w:p><w:r><w:t>DELETED-ROW-TEXT</w:t></w:r></w:p></w:tc></w:tr>'
        )
        result = self._publish_table_docx(row, {"row-del": "approved"})
        assert "DELETED-ROW-TEXT" not in result.public_html
        assert result.report.revisions[0].action == "keep"

    def test_deleted_row_marker_rejected_restores_row(self):
        row = (
            "<w:tr><w:trPr><w:del w:id=\"row-del\"/></w:trPr>"
            '<w:tc><w:p><w:r><w:t>RESTORED-ROW-TEXT</w:t></w:r></w:p></w:tc></w:tr>'
        )
        result = self._publish_table_docx(row, {"row-del": "rejected"})
        assert "RESTORED-ROW-TEXT" in result.public_html
        assert result.report.revisions[0].action == ACTION_DROP_MARKER

    def test_inserted_row_marker_pending_removes_row(self):
        row = (
            "<w:tr><w:trPr><w:ins w:id=\"row-ins\"/></w:trPr>"
            '<w:tc><w:p><w:r><w:t>INSERTED-ROW-TEXT</w:t></w:r></w:p></w:tc></w:tr>'
        )
        result = self._publish_table_docx(row, {"row-ins": "pending"})
        assert "INSERTED-ROW-TEXT" not in result.public_html
        assert result.report.revisions[0].action == ACTION_REMOVE_ROW

    def test_inserted_row_marker_approved_keeps_row(self):
        row = (
            "<w:tr><w:trPr><w:ins w:id=\"row-ins\"/></w:trPr>"
            '<w:tc><w:p><w:r><w:t>APPROVED-ROW-TEXT</w:t></w:r></w:p></w:tc></w:tr>'
        )
        result = self._publish_table_docx(row, {"row-ins": "approved"})
        assert "APPROVED-ROW-TEXT" in result.public_html
        assert result.report.revisions[0].action == "keep"


class DecisionNormalizationTests(object):
    @pytest.mark.parametrize(
        "value,expected",
        [
            ("approved", "approved"),
            ("ACCEPT", "approved"),
            ("核准", "approved"),
            ("批准", "approved"),
            ("rejected", "rejected"),
            ("RETURNED", "rejected"),
            ("退回", "rejected"),
            ("驳回", "rejected"),
            ("pending", "pending"),
            ("DEFERRED", "pending"),
            ("暂缓", "pending"),
            ("未批准", "pending"),
        ],
    )
    def test_decision_aliases(self, value, expected):
        assert normalize_decision(value) == expected

    def test_unknown_decision_raises(self):
        with pytest.raises(InvalidRevisionDecisionError):
            normalize_decision("unknown-state")

    def test_revisions_module_is_exported(self):
        assert mammoth.revisions is revisions


def _build_minimal_docx(document_xml):
    import zipfile as _zipfile

    buffer = io.BytesIO()
    with _zipfile.ZipFile(buffer, "w", _zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" '
            'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        archive.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rIdOffice" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/>'
            "</Relationships>",
        )
        archive.writestr("word/document.xml", document_xml)
        archive.writestr(
            "word/_rels/document.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>',
        )
    return buffer.getvalue()


class AcceptanceScriptTests(object):
    def test_recipe_acceptance_check_runs_and_passes(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script_path = os.path.join(
            repo_root, "recipes", "revision_publication_check.py"
        )
        process = subprocess.run(
            [sys.executable, script_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=dict(os.environ),
            timeout=60,
        )
        output = process.stdout.decode("utf-8", errors="replace")
        assert process.returncode == 0, output
        assert "ACCEPTANCE SUMMARY: 65 passed, 0 failed" in output
        assert "Exit 1: public HTML leakage assertions" in output
        assert "Exit 2: actual full-text index material" in output
        assert "Exit 3: image callbacks and derived links" in output
        assert "Internal integrity comparison" in output
