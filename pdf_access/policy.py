"""Per-export authorization grants for the pdfplumber access layer.

Authorization is decided separately for every export. The registry
outlives any single open document so that revoking a grant also applies
to a document reopened later from the same input stream.
"""

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, Literal

ReaderStatus = Literal["unknown", "active", "revoked"]


class AuthorizationError(PermissionError):
    """Raised when a reader reaches for a page outside an export grant."""


@dataclass(frozen=True)
class AuthorizationGrant:
    reader_id: str
    allowed_pages: FrozenSet[int]

    @classmethod
    def create(
        cls, reader_id: str, pages: Iterable[int]
    ) -> "AuthorizationGrant":
        normalized = tuple(pages)
        if not normalized:
            raise ValueError("an authorization grant must cover at least one page")
        if any(page < 1 for page in normalized):
            raise ValueError("page numbers are 1-based and must be positive")
        if len(set(normalized)) != len(normalized):
            raise ValueError(f"duplicate pages in grant for reader {reader_id!r}")
        return cls(reader_id=reader_id, allowed_pages=frozenset(normalized))

    def covers(self, page_number: int) -> bool:
        return page_number in self.allowed_pages


@dataclass
class AuthorizationRegistry:
    _grants: Dict[str, AuthorizationGrant] = field(default_factory=dict)
    _revoked: set = field(default_factory=set)

    def issue(self, grant: AuthorizationGrant) -> AuthorizationGrant:
        if grant.reader_id in self._grants:
            raise ValueError(f"grant already issued for reader {grant.reader_id!r}")
        self._grants[grant.reader_id] = grant
        return grant

    def grant_for(self, reader_id: str) -> AuthorizationGrant:
        if reader_id in self._revoked:
            raise AuthorizationError(
                f"authorization for reader {reader_id!r} has been revoked"
            )
        grant = self._grants.get(reader_id)
        if grant is None:
            raise AuthorizationError(
                f"no authorization on record for reader {reader_id!r}"
            )
        return grant

    def revoke(self, reader_id: str) -> None:
        if reader_id not in self._grants:
            raise AuthorizationError(
                f"no authorization on record for reader {reader_id!r}"
            )
        self._revoked.add(reader_id)

    def is_revoked(self, reader_id: str) -> bool:
        return reader_id in self._revoked

    def status(self, reader_id: str) -> ReaderStatus:
        if reader_id in self._revoked:
            return "revoked"
        if reader_id in self._grants:
            return "active"
        return "unknown"

    def require_page(self, reader_id: str, page_number: int) -> None:
        grant = self.grant_for(reader_id)
        if not grant.covers(page_number):
            raise AuthorizationError(
                f"reader {reader_id!r} is not authorized for page {page_number}"
            )
