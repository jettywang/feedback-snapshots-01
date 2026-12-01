"""Offline contract tests for the page-scoped pdfplumber integration.

Scenario under test:

* one authorized PDF is opened once and pre-parsed internally;
* the internal duty officer keeps the full document;
* two external experts receive separate exports for different pages;
* the parsed pages are shared, but each export's object scope must stay
  limited to its own grant even though the underlying pdfplumber
  document caches the parsed objects.

The sample PDF is built in-process (see ``pdf_access.sample``), so the
suite needs no network access and no binary fixture on disk.
"""

from io import BytesIO

import pytest

from pdf_access.access import (
    AuthorizedPDF,
    ExportedDocument,
    InternalDocument,
    PageView,
)
from pdf_access.policy import (
    AuthorizationError,
    AuthorizationGrant,
    AuthorizationRegistry,
)
from pdf_access.sample import (
    PAGE_FILLS,
    PAGE_MARKERS,
    SAMPLE_TITLE,
    build_sample_pdf,
)

ALPHA_READER = "expert-alpha"
BETA_READER = "expert-beta"


@pytest.fixture(scope="module")
def sample_bytes():
    return build_sample_pdf()


@pytest.fixture()
def registry():
    registry = AuthorizationRegistry()
    registry.issue(AuthorizationGrant.create(ALPHA_READER, [1]))
    registry.issue(AuthorizationGrant.create(BETA_READER, [2]))
    return registry


def test_sample_is_two_pages_with_identical_titles(sample_bytes):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), AuthorizationRegistry())
    try:
        assert document.total_pages == 2
        assert document.page_titles == [SAMPLE_TITLE, SAMPLE_TITLE]
    finally:
        document.close()


def test_sample_pages_hold_distinct_objects(sample_bytes):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), AuthorizationRegistry())
    try:
        internal = document.internal_view()
        page_one, page_two = internal.pages

        assert PAGE_MARKERS[0] in page_one.extract_text()
        assert PAGE_MARKERS[1] in page_two.extract_text()
        assert page_one.rects[0]["non_stroking_color"] == PAGE_FILLS[0]
        assert page_two.rects[0]["non_stroking_color"] == PAGE_FILLS[1]
    finally:
        document.close()


def test_preparse_materializes_and_reuses_page_objects(registry, sample_bytes):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), registry)
    try:
        document.preparse()

        alpha = document.export_for(ALPHA_READER)
        raw_page = alpha.page(1).raw_page

        assert hasattr(raw_page, "_objects")
        assert alpha.page(1).objects is raw_page.objects
        assert alpha.page(1).raw_page is document.internal_view().page(1).raw_page
    finally:
        document.close()


def test_internal_reader_keeps_the_full_preparsed_document(registry, sample_bytes):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), registry)
    try:
        document.preparse()
        internal = document.internal_view()

        assert isinstance(internal, InternalDocument)
        assert internal.page_numbers == [1, 2]
        assert len(internal.pages) == document.total_pages

        object_pages = {
            obj["page_number"]
            for objects in internal.objects.values()
            for obj in objects
        }
        assert object_pages == {1, 2}

        combined_text = internal.extract_text()
        assert PAGE_MARKERS[0] in combined_text
        assert PAGE_MARKERS[1] in combined_text
    finally:
        document.close()


def test_exports_interleaved_over_one_parsed_document_have_disjoint_pages(
    registry, sample_bytes
):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), registry)
    try:
        document.preparse()

        alpha = document.export_for(ALPHA_READER)
        assert isinstance(alpha, ExportedDocument)
        beta = document.export_for(BETA_READER)

        assert alpha.page_identities == [1]
        assert beta.page_identities == [2]
        assert set(alpha.page_identities).isdisjoint(beta.page_identities)
        assert all(isinstance(view, PageView) for view in alpha.pages)

        assert alpha.page(1).title == SAMPLE_TITLE
        assert beta.page(2).title == SAMPLE_TITLE
        assert alpha.page(1).raw_page is not beta.page(2).raw_page

        raw_pages = document.internal_view().pages
        assert alpha.page(1).raw_page is raw_pages[0].raw_page
        assert beta.page(2).raw_page is raw_pages[1].raw_page
    finally:
        document.close()


def test_each_export_only_owns_its_own_pages_objects(registry, sample_bytes):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), registry)
    try:
        document.preparse()

        alpha = document.export_for(ALPHA_READER)
        beta = document.export_for(BETA_READER)

        alpha_objects = alpha.objects
        beta_objects = beta.objects

        alpha_pages = {
            obj["page_number"]
            for objects in alpha_objects.values()
            for obj in objects
        }
        beta_pages = {
            obj["page_number"]
            for objects in beta_objects.values()
            for obj in objects
        }
        assert alpha_pages == {1}
        assert beta_pages == {2}

        joined = "".join(char["text"] for char in alpha_objects["char"])
        assert PAGE_MARKERS[0] in joined
        assert PAGE_MARKERS[1] not in joined
        joined_beta = "".join(char["text"] for char in beta_objects["char"])
        assert PAGE_MARKERS[1] in joined_beta
        assert PAGE_MARKERS[0] not in joined_beta

        assert alpha_objects["rect"][0]["non_stroking_color"] == PAGE_FILLS[0]
        assert beta_objects["rect"][0]["non_stroking_color"] == PAGE_FILLS[1]
        assert alpha.page(1).objects["rect"][0] is alpha_objects["rect"][0]

        with pytest.raises(AuthorizationError):
            alpha.page(2)
        with pytest.raises(AuthorizationError):
            beta.page(1)
    finally:
        document.close()


def test_export_views_hide_the_unscoped_underlying_document(registry, sample_bytes):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), registry)
    try:
        document.preparse()
        alpha = document.export_for(ALPHA_READER)
        view = alpha.page(1)

        assert not hasattr(alpha, "raw_pdf")
        assert not hasattr(view, "pdf")
        assert not hasattr(view.objects, "raw")
    finally:
        document.close()


def test_released_and_revoked_grant_blocks_cached_page_access(registry, sample_bytes):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), registry)
    try:
        document.preparse()
        alpha = document.export_for(ALPHA_READER)
        page_view = alpha.page(1)

        alpha.release()
        registry.revoke(ALPHA_READER)

        assert registry.status(ALPHA_READER) == "revoked"
        with pytest.raises(AuthorizationError):
            alpha.page(1)
        with pytest.raises(AuthorizationError):
            alpha.objects
        with pytest.raises(AuthorizationError):
            page_view.objects
    finally:
        document.close()


def test_reopen_from_same_stream_enforces_revocation_and_keeps_others(
    registry, sample_bytes
):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), registry)
    try:
        document.preparse()
        alpha = document.export_for(ALPHA_READER)
        beta = document.export_for(BETA_READER)
        assert alpha.page_identities == [1]
        assert beta.page_identities == [2]

        alpha.release()
        beta.release()
        registry.revoke(ALPHA_READER)

        reopened = document.reopen(BytesIO(sample_bytes))
        assert reopened is not document
    finally:
        if "reopened" in locals():
            reopened.close()

    reopened = AuthorizedPDF.open(BytesIO(sample_bytes), registry)
    try:
        assert reopened.total_pages == 2
        reopened.preparse()

        with pytest.raises(AuthorizationError):
            reopened.export_for(ALPHA_READER)

        beta_again = reopened.export_for(BETA_READER)
        assert beta_again.page_identities == [2]
        assert beta_again.page(2).objects["rect"][0][
            "non_stroking_color"
        ] == PAGE_FILLS[1]

        internal = reopened.internal_view()
        assert internal.page_numbers == [1, 2]
        assert {
            obj["page_number"]
            for objects in internal.objects.values()
            for obj in objects
        } == {1, 2}
    finally:
        reopened.close()


def test_two_exports_never_share_object_scope(registry, sample_bytes):
    document = AuthorizedPDF.open(BytesIO(sample_bytes), registry)
    try:
        document.preparse()
        alpha = document.export_for(ALPHA_READER)
        beta = document.export_for(BETA_READER)

        alpha_ids = {id(obj) for objects in alpha.objects.values() for obj in objects}
        beta_ids = {id(obj) for objects in beta.objects.values() for obj in objects}
        assert alpha_ids.isdisjoint(beta_ids)

        assert alpha.page_numbers != beta.page_numbers
    finally:
        document.close()
