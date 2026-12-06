from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from .totp import TOTP

MigrationStatus = Literal["migrated", "unchanged", "pending", "rejected"]

_ALGORITHMS: dict[str, Any] = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}
_URI_DIGITS = frozenset({6, 7, 8})
_MAX_TOTP_INTERVAL = 120


@dataclass(frozen=True, slots=True)
class TOTPVersionRule:
    """Defaults documented for one version of the legacy enrollment schema.

    A rule is only allowed to fill a parameter that is absent from the legacy
    record.  Leaving a field as ``None`` means that version never documented a
    value for it, so affected records must remain pending review.
    """

    algorithm: str | None = None
    digits: int | None = None
    period: int | None = None


@dataclass(frozen=True, slots=True)
class TOTPParameterConfirmation:
    """Parameters resolved for one device by a later, auditable work order."""

    ticket: str
    algorithm: str | None = None
    digits: int | None = None
    period: int | None = None


@dataclass(frozen=True, slots=True)
class LegacyTOTPEnrollment:
    """One TOTP enrollment read from the legacy database.

    ``algorithm``, ``digits``, and ``period`` are the values actually stored by
    the old schema.  ``None`` means the value is missing, not that PyOTP's
    defaults should be assumed.  The secret is never regenerated, so an active
    authenticator does not need to be rebound.
    """

    device_id: str
    secret: str
    name: str
    issuer: str | None = None
    algorithm: str | None = None
    digits: int | None = None
    period: int | None = None
    version: str | None = None
    active: bool = False
    confirmation: TOTPParameterConfirmation | None = None


@dataclass(frozen=True, slots=True)
class TOTPEnrollmentParameters:
    algorithm: str
    digits: int
    period: int


@dataclass(frozen=True, slots=True)
class TOTPMigrationEntry:
    device_id: str
    status: MigrationStatus
    detail: str = ""
    uri: str | None = None
    parameters: TOTPEnrollmentParameters | None = None

    @property
    def successful(self) -> bool:
        return self.status in ("migrated", "unchanged")


@dataclass(frozen=True, slots=True)
class TOTPMigrationReport:
    """Outcome of one migration pass, in input order.

    ``enrollments`` contains only records with a usable otpauth URI.  It is the
    stable, repeatable view of the migration; statuses can legitimately change
    from ``migrated`` to ``unchanged`` when a completed batch is re-run.
    """

    entries: tuple[TOTPMigrationEntry, ...]

    @property
    def enrollments(self) -> dict[str, str]:
        return {entry.device_id: entry.uri for entry in self.entries if entry.successful and entry.uri is not None}

    def entries_with_status(self, status: MigrationStatus) -> tuple[TOTPMigrationEntry, ...]:
        return tuple(entry for entry in self.entries if entry.status == status)


class TOTPEnrollmentStore(Protocol):
    """The unified store that holds one otpauth URI per device.

    ``apply_migrations`` may receive several updates for one batch.  Callers
    should implement it using an atomic transaction where possible.  If the
    batch is interrupted after some writes, re-running the migration is safe:
    already-written values are compared on read-back and are not rewritten.
    """

    def get_enrollment(self, device_id: str) -> str | None:
        """Return the current unified enrollment URI, or ``None`` if absent."""

    def apply_migrations(self, updates: Sequence[tuple[str, str]]) -> None:
        """Persist ``(device_id, otpauth_uri)`` updates."""


class InMemoryTOTPEnrollmentStore:
    """Small local store useful for tests and one-off migrations."""

    def __init__(self, enrollments: Mapping[str, str] | None = None) -> None:
        self._enrollments = dict(enrollments or {})

    def get_enrollment(self, device_id: str) -> str | None:
        return self._enrollments.get(device_id)

    def apply_migrations(self, updates: Sequence[tuple[str, str]]) -> None:
        for device_id, uri in updates:
            self._enrollments[device_id] = uri

    def snapshot(self) -> dict[str, str]:
        return dict(self._enrollments)


@dataclass(frozen=True, slots=True)
class _Resolution:
    parameters: TOTPEnrollmentParameters | None
    detail: str = ""


def _parse_uri(uri: str) -> Any:
    from . import parse_uri

    return parse_uri(uri)


def _normalize_algorithm(value: str | None) -> str | None:
    if value is None:
        return None
    return value.strip().upper()


def _values_equal(field: str, left: object, right: object) -> bool:
    if field == "algorithm":
        return _normalize_algorithm(str(left)) == _normalize_algorithm(str(right))
    return left == right


def _field_value(
    record: LegacyTOTPEnrollment,
    confirmation: TOTPParameterConfirmation | None,
    rule: TOTPVersionRule | None,
    field: str,
) -> tuple[object | None, str | None, str | None]:
    record_value = getattr(record, field)
    confirmed_value = getattr(confirmation, field) if confirmation is not None else None
    rule_value = getattr(rule, field) if rule is not None else None

    if record_value is not None:
        if confirmation is not None and confirmed_value is not None:
            if not _values_equal(field, record_value, confirmed_value):
                return None, None, f"stored {field} conflicts with ticket {confirmation.ticket}"
        return record_value, "record", None
    if confirmed_value is not None:
        assert confirmation is not None
        if rule_value is not None and not _values_equal(field, confirmed_value, rule_value):
            return None, None, f"ticket {confirmation.ticket} conflicts with the version rule for {field}"
        return confirmed_value, f"ticket:{confirmation.ticket}", None
    if rule_value is not None:
        return rule_value, "version-rule", None
    return None, None, None


def _resolve_parameters(record: LegacyTOTPEnrollment, version_rules: Mapping[str, TOTPVersionRule]) -> _Resolution:
    confirmation = record.confirmation
    if confirmation is not None and not confirmation.ticket.strip():
        return _Resolution(None, "confirmation has no ticket reference")

    rule = version_rules.get(record.version) if record.version is not None else None

    algorithm, algorithm_source, algorithm_conflict = _field_value(record, confirmation, rule, "algorithm")
    digits, digits_source, digits_conflict = _field_value(record, confirmation, rule, "digits")
    period, period_source, period_conflict = _field_value(record, confirmation, rule, "period")

    conflicts = [detail for detail in (algorithm_conflict, digits_conflict, period_conflict) if detail]
    if conflicts:
        return _Resolution(None, "; ".join(conflicts))

    missing: list[str] = []
    sources: list[str] = []
    for field, value, source in (
        ("algorithm", algorithm, algorithm_source),
        ("digits", digits, digits_source),
        ("period", period, period_source),
    ):
        if value is None:
            missing.append(field)
        elif source is not None:
            sources.append(f"{field}={source}")

    if missing:
        if record.version is None:
            detail = f"missing {', '.join(missing)} and no legacy version"
        elif rule is None:
            detail = f"missing {', '.join(missing)} and version {record.version!r} has no rule"
        else:
            detail = f"missing {', '.join(missing)} and version {record.version!r} does not define them"
        return _Resolution(None, detail)

    assert algorithm is not None and digits is not None and period is not None
    normalized_algorithm = _normalize_algorithm(str(algorithm))
    if normalized_algorithm not in _ALGORITHMS:
        return _Resolution(None, f"unsupported algorithm {algorithm!r}")
    if not isinstance(digits, int) or isinstance(digits, bool):
        return _Resolution(None, f"digits {digits!r} is not an integer")
    if digits not in _URI_DIGITS:
        return _Resolution(None, f"digits {digits!r} cannot be represented in an otpauth URI")
    if not isinstance(period, int) or isinstance(period, bool):
        return _Resolution(None, f"period {period!r} is not an integer")
    if not 0 < period <= _MAX_TOTP_INTERVAL:
        return _Resolution(None, f"period {period!r} cannot be represented by PyOTP")

    return _Resolution(
        TOTPEnrollmentParameters(algorithm=normalized_algorithm, digits=digits, period=period),
        ", ".join(sources),
    )


def _readback_matches(
    legacy: TOTP,
    readback: TOTP,
    parameters: TOTPEnrollmentParameters,
    name: str,
    issuer: str | None,
) -> str | None:
    if readback.digest is not legacy.digest:
        return "read-back algorithm differs from the legacy validator"
    if readback.digits != parameters.digits:
        return "read-back digits differ from the legacy validator"
    if readback.interval != parameters.period:
        return "read-back period differs from the legacy validator"
    if readback.name != name:
        return "read-back account name differs from the legacy record"
    if readback.issuer != issuer:
        return "read-back issuer differs from the legacy record"
    try:
        if readback.byte_secret() != legacy.byte_secret():
            return "read-back secret differs from the legacy record"
    except ValueError as error:
        return f"read-back secret is invalid: {error}"
    return None


def _verified_uri(
    record: LegacyTOTPEnrollment,
    parameters: TOTPEnrollmentParameters,
    verification_times: Sequence[int | float],
) -> tuple[str | None, str]:
    digest = _ALGORITHMS[parameters.algorithm]
    try:
        legacy = TOTP(
            record.secret,
            digits=parameters.digits,
            digest=digest,
            name=record.name,
            issuer=record.issuer,
            interval=parameters.period,
        )
    except (TypeError, ValueError) as error:
        return None, f"legacy validator rejected the record: {error}"

    try:
        uri = legacy.provisioning_uri()
    except (TypeError, ValueError) as error:
        return None, f"provisioning URI could not be generated: {error}"

    try:
        readback = _parse_uri(uri)
    except (TypeError, ValueError) as error:
        return None, f"provisioning URI could not be read back: {error}"
    if not isinstance(readback, TOTP):
        return None, "read-back did not produce a TOTP enrollment"

    mismatch = _readback_matches(legacy, readback, parameters, record.name, record.issuer)
    if mismatch is not None:
        return None, mismatch

    for for_time in verification_times:
        try:
            legacy_code = legacy.at(for_time)
            readback_code = readback.at(for_time)
            legacy_accepted = legacy.verify(readback_code, for_time=for_time)
            readback_accepted = readback.verify(legacy_code, for_time=for_time)
        except (TypeError, ValueError, OverflowError) as error:
            return None, f"fixed-time check failed at {for_time!r}: {error}"
        if legacy_code != readback_code:
            return None, f"legacy and read-back codes differ at {for_time!r}"
        if not legacy_accepted or not readback_accepted:
            return None, f"legacy and read-back validators disagree at {for_time!r}"

    return uri, ""


def _same_enrollment(existing_uri: str, candidate_uri: str) -> bool:
    try:
        existing = _parse_uri(existing_uri)
    except (TypeError, ValueError):
        return False
    try:
        candidate = _parse_uri(candidate_uri)
    except (TypeError, ValueError):
        return False
    if not isinstance(existing, TOTP) or not isinstance(candidate, TOTP):
        return False
    if existing.digest is not candidate.digest:
        return False
    if (existing.digits, existing.interval, existing.name, existing.issuer) != (
        candidate.digits,
        candidate.interval,
        candidate.name,
        candidate.issuer,
    ):
        return False
    try:
        return existing.byte_secret() == candidate.byte_secret()
    except ValueError:
        return False


def _entry_for_record(
    record: LegacyTOTPEnrollment,
    store: TOTPEnrollmentStore,
    version_rules: Mapping[str, TOTPVersionRule],
    verification_times: Sequence[int | float],
) -> TOTPMigrationEntry:
    resolution = _resolve_parameters(record, version_rules)
    if resolution.parameters is None:
        return TOTPMigrationEntry(record.device_id, "pending", resolution.detail)

    candidate_uri, failure = _verified_uri(record, resolution.parameters, verification_times)
    if candidate_uri is None:
        return TOTPMigrationEntry(
            record.device_id,
            "rejected",
            failure,
            parameters=resolution.parameters,
        )

    existing_uri = store.get_enrollment(record.device_id)
    if existing_uri is not None:
        if _same_enrollment(existing_uri, candidate_uri):
            return TOTPMigrationEntry(
                record.device_id,
                "unchanged",
                "existing otpauth record already matches",
                uri=existing_uri,
                parameters=resolution.parameters,
            )
        return TOTPMigrationEntry(
            record.device_id,
            "pending",
            "existing otpauth record differs; review before replacing it",
            parameters=resolution.parameters,
        )

    return TOTPMigrationEntry(
        record.device_id,
        "migrated",
        resolution.detail,
        uri=candidate_uri,
        parameters=resolution.parameters,
    )


def _deduplicate_entries(entries: Sequence[TOTPMigrationEntry]) -> tuple[TOTPMigrationEntry, ...]:
    """Keep the first record for each device authoritative within a batch.

    Legacy exports can contain the same device more than once.  A later
    duplicate is reported but never allowed to replace the first record.
    """

    first_by_device: dict[str, TOTPMigrationEntry] = {}
    result: list[TOTPMigrationEntry] = []
    for entry in entries:
        first = first_by_device.get(entry.device_id)
        if first is None:
            first_by_device[entry.device_id] = entry
            result.append(entry)
            continue
        if first.uri is not None and entry.uri is not None:
            if _same_enrollment(first.uri, entry.uri):
                result.append(
                    TOTPMigrationEntry(
                        entry.device_id,
                        "unchanged",
                        "duplicate record resolves to the same enrollment",
                        uri=first.uri,
                        parameters=entry.parameters,
                    )
                )
            else:
                result.append(
                    TOTPMigrationEntry(
                        entry.device_id,
                        "pending",
                        "duplicate device id resolves to conflicting enrollments; review before replacing it",
                        parameters=entry.parameters,
                    )
                )
        elif first.uri is not None:
            result.append(
                TOTPMigrationEntry(
                    entry.device_id,
                    "pending",
                    f"duplicate device id conflicts with an earlier {first.status} enrollment",
                    parameters=entry.parameters,
                )
            )
        else:
            result.append(
                TOTPMigrationEntry(
                    entry.device_id,
                    "pending",
                    "duplicate device id follows an earlier unresolved record; review it",
                    parameters=entry.parameters,
                )
            )
    return tuple(result)


def migrate_totp_enrollments(
    records: Iterable[LegacyTOTPEnrollment],
    store: TOTPEnrollmentStore,
    *,
    version_rules: Mapping[str, TOTPVersionRule],
    verification_times: Sequence[int | float] = (),
) -> TOTPMigrationReport:
    """Migrate legacy TOTP enrollments into verified otpauth records.

    Every candidate URI is generated from the legacy secret and the parameters
    that device actually used.  It is then parsed again and compared with a
    validator built from the legacy parameters at every fixed
    ``verification_times`` checkpoint.  A record is written only when that
    comparison succeeds.  Missing parameters are filled only by a
    :class:`TOTPVersionRule` documented for the record's version or by an
    auditable :class:`TOTPParameterConfirmation` from a later ticket; other
    records are left pending.

    Existing unified records are never replaced by this function.  Identical
    existing records are reported as unchanged.  If an existing URI differs
    from the candidate, the device is marked pending and its original record is
    preserved for review.

    ``apply_migrations`` is called once with all successful new records.  If a
    store fails part way through a batch, the exception propagates and a later
    run converges on the same final records without rewriting valid ones.

    :param verification_times: fixed Unix timestamps or datetimes at which the
        legacy and read-back validators must agree.  At least one checkpoint is
        required; use times on both sides of the device's period boundaries.
    """

    if not verification_times:
        raise ValueError("at least one fixed verification time is required")
    resolved = tuple(_entry_for_record(record, store, version_rules, verification_times) for record in records)
    entries = _deduplicate_entries(resolved)
    updates = tuple(
        (entry.device_id, entry.uri) for entry in entries if entry.status == "migrated" and entry.uri is not None
    )
    if updates:
        store.apply_migrations(updates)
    return TOTPMigrationReport(entries)


__all__ = [
    "InMemoryTOTPEnrollmentStore",
    "LegacyTOTPEnrollment",
    "MigrationStatus",
    "TOTPEnrollmentParameters",
    "TOTPEnrollmentStore",
    "TOTPMigrationEntry",
    "TOTPMigrationReport",
    "TOTPParameterConfirmation",
    "TOTPVersionRule",
    "migrate_totp_enrollments",
]
