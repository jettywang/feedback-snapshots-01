"""
Enrollment import and migration helpers.

After organizational changes (for example, teams merging), the issuer and
account display names stored in historical enrollment documents may no
longer match the current directory, while the business account IDs already
have a curated mapping. This module provides a migration entry point that
stably attributes such historical documents to existing accounts without
disturbing their credentials.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from . import parse_uri
from .otp import OTP


@dataclass(frozen=True)
class EnrollmentDocument:
    """
    A single enrollment record to import or migrate.

    :param source: origin of the record (the system that produced it)
    :param account_id: account ID recorded on the document
    :param uri: ``otpauth://`` provisioning URI, kept verbatim for readback
    """

    source: str
    account_id: str
    uri: str


@dataclass(frozen=True)
class ImportedCredential:
    """
    Outcome for a successfully imported credential.

    :param account_id: business account ID that owns the credential
    :param uri: stored ``otpauth://`` provisioning URI
    """

    account_id: str
    uri: str


@dataclass(frozen=True)
class ImportConflict:
    """
    A document that could not be imported without replacing an existing device.

    :param account_id: business account ID named on the document
    :param reason: why the document was rejected
    """

    account_id: str
    reason: str


@dataclass
class ImportReport:
    """
    Result of :meth:`EnrollmentRegistry.import_enrollments`.

    :param imported: newly stored credentials
    :param duplicates: documents already represented by the stored credential
    :param conflicts: documents rejected to protect an existing device
    """

    imported: list[ImportedCredential] = field(default_factory=list)
    duplicates: list[ImportedCredential] = field(default_factory=list)
    conflicts: list[ImportConflict] = field(default_factory=list)


@dataclass(frozen=True)
class MigratedEnrollment:
    """
    A historical document attributed to an existing account.

    :param source: origin of the historical record
    :param account_id: account ID recorded on the historical document
    :param target_account_id: business account ID the document was attributed to
    :param uri: the document's ``otpauth://`` URI, preserved verbatim
    """

    source: str
    account_id: str
    target_account_id: str
    uri: str


@dataclass(frozen=True)
class MigrationConflict:
    """
    A historical document whose mapping could not be applied safely.

    :param source: origin of the historical record
    :param account_id: account ID recorded on the historical document
    :param target_account_id: business account ID the mapping pointed at
    :param reason: why the mapping was rejected
    """

    source: str
    account_id: str
    target_account_id: str | None
    reason: str


@dataclass
class MigrationReport:
    """
    Result of :meth:`EnrollmentRegistry.migrate_enrollments`.

    :param migrated: historical documents newly attributed to an account
    :param duplicates: documents already attributed; migrating them again
        does not add another credential
    :param conflicts: documents whose mapping was rejected; the existing
        device is never replaced
    :param unmapped: documents with no mapping entry; left unattributed
    """

    migrated: list[MigratedEnrollment] = field(default_factory=list)
    duplicates: list[MigratedEnrollment] = field(default_factory=list)
    conflicts: list[MigrationConflict] = field(default_factory=list)
    unmapped: list[EnrollmentDocument] = field(default_factory=list)


class _Credential:
    """A device credential plus the historical documents attributed to it."""

    def __init__(self, uri: str, otp: OTP) -> None:
        self.uri = uri
        self.otp = otp
        self.history: dict[tuple[str, str], str] = {}


def _secret_fingerprint(otp: OTP) -> str:
    return otp.secret.upper()


class EnrollmentRegistry:
    """
    In-memory enrollment store keyed by business account ID.

    Accounts are keyed by their business account ID, never by issuer or
    display name, so two issuers may share a display name without their
    documents being conflated. URIs are validated with
    :func:`pyotp.parse_uri` and stored verbatim, preserving the otpauth
    encoding of display names that contain the label separator.
    """

    def __init__(self) -> None:
        self._credentials: dict[str, _Credential] = {}

    def import_enrollments(self, documents: Iterable[EnrollmentDocument]) -> ImportReport:
        """
        Import current enrollment documents, one credential per account.

        Re-importing a document whose secret matches the stored credential
        is idempotent. A document whose secret differs from the stored
        credential is reported as a conflict and the existing device is
        kept.

        :param documents: enrollment documents to import
        :returns: report listing imported, duplicate, and conflicting documents
        :raises ValueError: if a document's URI is not a valid otpauth URI
        """
        report = ImportReport()
        for document in documents:
            otp = parse_uri(document.uri)
            existing = self._credentials.get(document.account_id)
            if existing is None:
                self._credentials[document.account_id] = _Credential(document.uri, otp)
                report.imported.append(ImportedCredential(document.account_id, document.uri))
            elif _secret_fingerprint(existing.otp) == _secret_fingerprint(otp):
                report.duplicates.append(ImportedCredential(document.account_id, existing.uri))
            else:
                report.conflicts.append(
                    ImportConflict(document.account_id, "account already has a different device; keeping the existing one")
                )
        return report

    def migrate_enrollments(
        self,
        documents: Iterable[EnrollmentDocument],
        mapping: Mapping[tuple[str, str], str],
    ) -> MigrationReport:
        """
        Attribute historical enrollment documents to existing accounts.

        Each document is resolved through ``mapping``, keyed by the real
        record source and account ID found on the document, to the business
        account ID that owns it. Documents without a mapping entry are
        reported as unmapped and left unattributed.

        Migration never creates or replaces a credential: a document whose
        secret differs from the target account's device, or whose target
        account has no imported credential, is reported as a conflict and
        the existing device is kept. Migrating the same document again is
        idempotent and does not add another credential.

        :param documents: historical enrollment documents
        :param mapping: curated mapping of ``(record source, account ID)``
            to the owning business account ID
        :returns: report listing migrated, duplicate, conflicting, and
            unmapped documents
        :raises ValueError: if a mapped document's URI is not a valid
            otpauth URI
        """
        report = MigrationReport()
        for document in documents:
            key = (document.source, document.account_id)
            target = mapping.get(key)
            if target is None:
                report.unmapped.append(document)
                continue
            otp = parse_uri(document.uri)
            record = MigratedEnrollment(document.source, document.account_id, target, document.uri)
            existing = self._credentials.get(target)
            if existing is None:
                report.conflicts.append(
                    MigrationConflict(
                        document.source, document.account_id, target, "target account has no imported credential"
                    )
                )
            elif _secret_fingerprint(existing.otp) != _secret_fingerprint(otp):
                report.conflicts.append(
                    MigrationConflict(
                        document.source,
                        document.account_id,
                        target,
                        "target account already has a different device; keeping the existing one",
                    )
                )
            elif key in existing.history:
                report.duplicates.append(record)
            else:
                existing.history[key] = document.uri
                report.migrated.append(record)
        return report

    def accounts(self) -> list[str]:
        """Return the business account IDs that hold a credential."""
        return sorted(self._credentials)

    def credential_count(self) -> int:
        """Return the number of stored credentials."""
        return len(self._credentials)

    def credential_uri(self, account_id: str) -> str | None:
        """Return the stored provisioning URI for an account, or None."""
        credential = self._credentials.get(account_id)
        return credential.uri if credential is not None else None

    def otp_for(self, account_id: str) -> OTP | None:
        """Return the parsed OTP object for an account, or None."""
        credential = self._credentials.get(account_id)
        return credential.otp if credential is not None else None

    def owner_of(self, source: str, account_id: str) -> str | None:
        """Return the business account ID a migrated document was attributed to, or None."""
        for account, credential in self._credentials.items():
            if (source, account_id) in credential.history:
                return account
        return None

    def migrated_uri(self, source: str, account_id: str) -> str | None:
        """Return the preserved URI of a migrated historical document, or None."""
        owner = self.owner_of(source, account_id)
        if owner is None:
            return None
        return self._credentials[owner].history[(source, account_id)]
