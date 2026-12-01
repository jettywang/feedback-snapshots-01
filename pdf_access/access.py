"""Page-scoped pdfplumber integration with per-export authorization.

A single parsed :class:`pdfplumber.PDF` is shared between an internal
reader and several external exports. Authorization is enforced on the
page handles and on every object collection derived from them; the
document-level object cache of the underlying PDF is never handed out,
because it is not scoped to any grant.
"""

from __future__ import annotations

from io import BytesIO
from typing import Any, Dict, List, Optional

import pdfplumber

from .policy import AuthorizationError, AuthorizationGrant, AuthorizationRegistry


def _page_title(page: pdfplumber.page.Page) -> str:
    return page.extract_text().splitlines()[0]


class _PageHandle:
    """Common surface for an internal page and an authorized page view."""

    def __init__(self, page: pdfplumber.page.Page) -> None:
        self._page = page

    @property
    def raw_page(self) -> pdfplumber.page.Page:
        return self._page

    @property
    def page_number(self) -> int:
        return self._page.page_number

    @property
    def title(self) -> str:
        return _page_title(self._page)

    def extract_text(self, **kwargs: Any) -> str:
        return self._page.extract_text(**kwargs)

    def extract_words(self, **kwargs: Any) -> List[Dict[str, Any]]:
        return self._page.extract_words(**kwargs)

    def extract_tables(self, **kwargs: Any) -> List[List[List[Any]]]:
        return self._page.extract_tables(**kwargs)

    def search(self, text: str, **kwargs: Any) -> List[Dict[str, Any]]:
        return self._page.search(text, **kwargs)

    def _check_live(self) -> None:
        return None

    @property
    def objects(self) -> Dict[str, List[Dict[str, Any]]]:
        self._check_live()
        return self._page.objects

    @property
    def chars(self) -> List[Dict[str, Any]]:
        self._check_live()
        return self._page.chars

    @property
    def rects(self) -> List[Dict[str, Any]]:
        self._check_live()
        return self._page.rects

    @property
    def lines(self) -> List[Dict[str, Any]]:
        self._check_live()
        return self._page.lines

    @property
    def curves(self) -> List[Dict[str, Any]]:
        self._check_live()
        return self._page.curves

    @property
    def images(self) -> List[Dict[str, Any]]:
        self._check_live()
        return self._page.images


class PageView(_PageHandle):
    """One page visible under a specific export grant."""

    def __init__(
        self,
        page: pdfplumber.page.Page,
        reader_id: str,
        registry: AuthorizationRegistry,
    ) -> None:
        super().__init__(page)
        self._reader_id = reader_id
        self._registry = registry

    @property
    def reader_id(self) -> str:
        return self._reader_id

    def _check_live(self) -> None:
        self._registry.require_page(self._reader_id, self._page.page_number)


class InternalPage(_PageHandle):
    """Unguarded page handle reserved for internal readers."""


class ExportedDocument:
    """A reader's export, limited to the pages covered by one grant."""

    def __init__(
        self,
        reader_id: str,
        grant: AuthorizationGrant,
        registry: AuthorizationRegistry,
        source: AuthorizedPDF,
        views: List[PageView],
    ) -> None:
        self._reader_id = reader_id
        self._grant = grant
        self._registry = registry
        self._source = source
        self._views = list(views)
        self._released = False

    @property
    def reader_id(self) -> str:
        return self._reader_id

    @property
    def page_numbers(self) -> List[int]:
        return sorted(self._grant.allowed_pages)

    def _require_live(self) -> None:
        if self._released:
            raise AuthorizationError(
                f"reader {self._reader_id!r} has released this export"
            )
        if self._registry.is_revoked(self._reader_id):
            raise AuthorizationError(
                f"authorization for reader {self._reader_id!r} has been revoked"
            )

    @property
    def pages(self) -> List[PageView]:
        self._require_live()
        return list(self._views)

    @property
    def page_identities(self) -> List[int]:
        self._require_live()
        return [view.raw_page.page_number for view in self._views]

    def page(self, page_number: int) -> PageView:
        self._require_live()
        self._registry.require_page(self._reader_id, page_number)
        for view in self._views:
            if view.page_number == page_number:
                return view
        raise AuthorizationError(
            f"reader {self._reader_id!r} is not authorized for page {page_number}"
        )

    @property
    def objects(self) -> Dict[str, List[Dict[str, Any]]]:
        self._require_live()
        merged: Dict[str, List[Dict[str, Any]]] = {}
        for view in self._views:
            view._check_live()
            for kind, items in view.objects.items():
                merged.setdefault(kind, []).extend(items)
        return merged

    def extract_text(self, **kwargs: Any) -> str:
        self._require_live()
        parts = [view.extract_text(**kwargs) for view in self._views]
        return "\n".join(parts)

    def release(self) -> None:
        if not self._released:
            self._released = True
            self._source._mark_released(self._reader_id)

    def close(self) -> None:
        self.release()

    def __enter__(self) -> "ExportedDocument":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.release()


class InternalDocument:
    """Full-document view for the internal duty officer."""

    def __init__(self, source: AuthorizedPDF) -> None:
        self._source = source
        self._pages = [InternalPage(page) for page in source._pdf.pages]

    @property
    def page_numbers(self) -> List[int]:
        return [page.page_number for page in self._pages]

    @property
    def pages(self) -> List[InternalPage]:
        return list(self._pages)

    def page(self, page_number: int) -> InternalPage:
        for page in self._pages:
            if page.page_number == page_number:
                return page
        raise KeyError(f"document has no page {page_number}")

    @property
    def objects(self) -> Dict[str, List[Dict[str, Any]]]:
        merged: Dict[str, List[Dict[str, Any]]] = {}
        for page in self._pages:
            for kind, items in page.objects.items():
                merged.setdefault(kind, []).extend(items)
        return merged

    def extract_text(self, **kwargs: Any) -> str:
        return "\n".join(page.extract_text(**kwargs) for page in self._pages)


class AuthorizedPDF:
    """A parsed pdfplumber document plus the exports handed out from it."""

    def __init__(
        self,
        stream: BytesIO,
        registry: AuthorizationRegistry,
        laparams: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not isinstance(stream, BytesIO):
            raise TypeError("stream must be an io.BytesIO instance")
        self._stream = stream
        self._registry = registry
        self._pdf = pdfplumber.open(stream, laparams=laparams)
        self._live_exports: Dict[str, ExportedDocument] = {}
        self._released_readers: set = set()

    @classmethod
    def open(
        cls,
        stream: BytesIO,
        registry: AuthorizationRegistry,
        laparams: Optional[Dict[str, Any]] = None,
    ) -> "AuthorizedPDF":
        return cls(stream, registry, laparams=laparams)

    @property
    def total_pages(self) -> int:
        return len(self._pdf.pages)

    @property
    def page_titles(self) -> List[str]:
        return [_page_title(page) for page in self._pdf.pages]

    def preparse(self) -> None:
        """Force every page and its object cache to materialize once."""

        for page in self._pdf.pages:
            list(page.objects)

    def internal_view(self) -> InternalDocument:
        return InternalDocument(self)

    def _page_by_number(self, page_number: int) -> pdfplumber.page.Page:
        for page in self._pdf.pages:
            if page.page_number == page_number:
                return page
        raise KeyError(f"document has no page {page_number}")

    def export_for(self, reader_id: str) -> ExportedDocument:
        grant = self._registry.grant_for(reader_id)
        if reader_id in self._live_exports:
            raise AuthorizationError(
                f"reader {reader_id!r} already holds a live export"
            )
        unknown = grant.allowed_pages - set(range(1, self.total_pages + 1))
        if unknown:
            raise KeyError(
                f"grant references pages outside the document: {sorted(unknown)}"
            )

        views = [
            PageView(self._page_by_number(number), reader_id, self._registry)
            for number in sorted(grant.allowed_pages)
        ]
        export = ExportedDocument(reader_id, grant, self._registry, self, views)
        self._live_exports[reader_id] = export
        return export

    def _mark_released(self, reader_id: str) -> None:
        self._live_exports.pop(reader_id, None)
        self._released_readers.add(reader_id)

    def reopen(self, stream: BytesIO) -> "AuthorizedPDF":
        """Close this session and reopen from the same input bytes."""

        if self._live_exports:
            holdouts = sorted(self._live_exports)
            raise AuthorizationError(
                f"cannot reopen while exports are still live: {holdouts}"
            )
        self.close()
        return AuthorizedPDF(stream, self._registry)

    def close(self) -> None:
        for export in list(self._live_exports.values()):
            export.release()
        self._pdf.close()

    def __enter__(self) -> "AuthorizedPDF":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()
