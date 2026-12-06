"""
Shared diagnostic handoff for otpauth provisioning.

The three producers that can report why an otpauth profile could not be
imported all use the same field rules defined here:

* profile generation (:func:`pyotp.utils.build_uri`),
* profile parsing (:func:`pyotp.parse_uri`), and
* business rejection (the constructors and verification APIs raising
  :class:`ValueError` / :class:`pyotp.exceptions.OTPVerificationError`).

A :class:`DiagnosticRecord` only carries safe, shareable fields. It never
stores the original URI, the shared secret, or the string representation of an
exception. Business code keeps its original configuration objects and the
original exception chain; the record is a redacted projection of them.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator, TextIO

__all__ = [
    "STAGE",
    "PARAM",
    "OUTCOME",
    "SHARED_FIELDS",
    "REASON_MESSAGES",
    "DiagnosticRecord",
    "DiagnosticRecorder",
    "record_from_exception",
    "diagnostic_span",
    "observe_parse_uri",
    "render_ticket",
]


class STAGE:
    """Where in the import handoff a result was produced."""

    PARSE = "parse"
    BUILD = "build"
    CONSTRUCT = "construct"
    GENERATION = "generation"
    VERIFICATION = "verification"


class PARAM:
    """Coarse parameter category a failure is attributed to.

    Categories deliberately identify the *kind* of parameter, never its
    value, so a shared record cannot leak secrets or account data.
    """

    SCHEME = "scheme"
    LABEL = "label"
    SECRET = "secret"
    ISSUER = "issuer"
    ALGORITHM = "algorithm"
    ENCODER = "encoder"
    DIGITS = "digits"
    PERIOD = "period"
    COUNTER = "counter"
    IMAGE = "image"
    INPUT = "input"
    OTP = "otp"
    TIME = "time"
    WINDOW = "window"
    TYPE = "type"
    UNKNOWN = "unknown"


class OUTCOME:
    """Shared vocabulary for whether a producer finished or was rejected."""

    SUCCESS = "success"
    REJECTED = "rejected"
    ERROR = "error"


#: Fixed, ordered set of fields every shared record exposes. Nothing else can
#: be attached, which keeps the public boundary free of URIs, keys or tracebacks.
SHARED_FIELDS: tuple[str, ...] = (
    "device_id",
    "outcome",
    "stage",
    "param",
    "reason",
    "message",
    "producer",
    "details",
)

#: Safe, human-readable wording for each reason code. These templates never
#: interpolate caller data, so the ticket text cannot echo a URI or secret.
REASON_MESSAGES: dict[str, str] = {
    "not_otpauth_scheme": "URI does not use the otpauth scheme",
    "unsupported_otp_type": "OTP type in the URI is not supported",
    "missing_secret": "No secret found in URI",
    "invalid_base32_secret": "Secret is not valid Base32",
    "secret_too_short": "Decoded secret is shorter than the required minimum length",
    "duplicate_parameter": "A security-sensitive parameter appears more than once",
    "issuer_mismatch": "Label issuer and parameter issuer do not match",
    "invalid_algorithm": "Algorithm must be SHA1, SHA256 or SHA512",
    "unsupported_digest": "Digest function must produce at least 18 bytes",
    "digits_out_of_range": "Digits may only be 6, 7, or 8",
    "digits_constructor_range": "Digits must be between 6 and 10",
    "period_out_of_range": "Period must be positive and at most 120 seconds",
    "non_integer_parameter": "Numeric parameter could not be parsed as an integer",
    "invalid_image_url": "Image parameter is not a valid https URL",
    "non_string_parameter": "otpauth URI parameters must be strings",
    "negative_input": "OTP input must be a positive integer",
    "digest_too_small": "Digest size is lower than 18 bytes",
    "time_out_of_range": "Time must be at or after the Unix epoch and before year 10000 UTC",
    "negative_window": "Valid window cannot be negative",
    "verification_failed": "OTP verification failed",
    "unexpected_error": "An unexpected error was redacted from the shared record",
}


@dataclass(frozen=True, slots=True)
class DiagnosticRecord:
    """Redacted, shareable projection of a producer result.

    Instances are immutable and restricted to :data:`SHARED_FIELDS`, so they
    can be handed to a support ticket system without exposing the original
    URI, the shared secret, or the underlying exception object.
    """

    device_id: str
    outcome: str
    stage: str
    param: str
    reason: str
    message: str
    producer: str
    details: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not isinstance(self.device_id, str) or not self.device_id:
            raise ValueError("device_id must be a non-empty string")
        if self.outcome not in (OUTCOME.SUCCESS, OUTCOME.REJECTED, OUTCOME.ERROR):
            raise ValueError(f"Unknown diagnostic outcome: {self.outcome!r}")
        if not isinstance(self.stage, str) or not self.stage:
            raise ValueError("stage must be a non-empty string")
        if not isinstance(self.param, str) or not self.param:
            raise ValueError("param must be a non-empty string")
        if not isinstance(self.reason, str) or not self.reason:
            raise ValueError("reason must be a non-empty string")
        if not isinstance(self.producer, str) or not self.producer:
            raise ValueError("producer must be a non-empty string")
        if not isinstance(self.details, tuple) or any(not isinstance(item, str) for item in self.details):
            raise ValueError("details must be a tuple of strings")
        object.__setattr__(self, "details", tuple(self.details))

    def to_public_fields(self) -> dict[str, Any]:
        """Return the structured, shareable fields as a plain dictionary."""
        return {name: getattr(self, name) for name in SHARED_FIELDS}


def _safe_message(reason: str) -> str:
    return REASON_MESSAGES.get(reason, REASON_MESSAGES["unexpected_error"])


def record_from_exception(
    device_id: str,
    error: BaseException,
    *,
    stage: str,
    producer: str,
    param: str | None = None,
    reason: str | None = None,
    details: tuple[str, ...] = (),
) -> DiagnosticRecord:
    """Build a shared record from an exception without retaining the exception.

    The exception itself is only read for optional metadata; it is never stored
    and its string representation is never copied into the record.
    """
    metadata = getattr(error, "__pyotp_diagnostic__", None)
    if isinstance(metadata, dict):
        stage = str(metadata.get("stage") or stage)
        param = str(metadata.get("param") or param or PARAM.UNKNOWN)
        reason = str(metadata.get("reason") or reason or "unexpected_error")
        producer = str(metadata.get("producer") or producer)
        extra_details = metadata.get("details")
        if isinstance(extra_details, tuple):
            details = details + tuple(item for item in extra_details if isinstance(item, str))
    else:
        param = param or PARAM.UNKNOWN
        reason = reason or "unexpected_error"
    return DiagnosticRecord(
        device_id=device_id,
        outcome=OUTCOME.ERROR,
        stage=stage,
        param=param,
        reason=reason,
        message=_safe_message(reason),
        producer=producer,
        details=tuple(details),
    )


def render_ticket(record: DiagnosticRecord) -> str:
    """Render the actual support-ticket text for a record.

    The text is derived solely from the shared fields, so it cannot contain the
    original URI, secret, or exception representation.
    """
    lines = [
        f"device_id: {record.device_id}",
        f"outcome: {record.outcome}",
        f"stage: {record.stage}",
        f"param: {record.param}",
        f"reason: {record.reason}",
        f"message: {record.message}",
        f"producer: {record.producer}",
    ]
    if record.details:
        lines.append("details: " + ", ".join(record.details))
    return "\n".join(lines) + "\n"


class DiagnosticRecorder:
    """Collect shared records for one import handoff and write support tickets.

    The recorder never sees URIs, secrets or exceptions: callers hand it
    already-redacted :class:`DiagnosticRecord` objects.
    """

    def __init__(self) -> None:
        self._records: list[DiagnosticRecord] = []

    @property
    def records(self) -> tuple[DiagnosticRecord, ...]:
        return tuple(self._records)

    def add(self, record: DiagnosticRecord) -> DiagnosticRecord:
        if not isinstance(record, DiagnosticRecord):
            raise TypeError("only DiagnosticRecord instances can be recorded")
        self._records.append(record)
        return record

    def success(
        self,
        device_id: str,
        *,
        stage: str = STAGE.PARSE,
        producer: str = "pyotp.parse_uri",
        details: tuple[str, ...] = (),
    ) -> DiagnosticRecord:
        return self.add(
            DiagnosticRecord(
                device_id=device_id,
                outcome=OUTCOME.SUCCESS,
                stage=stage,
                param=PARAM.UNKNOWN,
                reason="ok",
                message="Profile imported successfully",
                producer=producer,
                details=details,
            )
        )

    def failure(
        self,
        device_id: str,
        error: BaseException,
        *,
        stage: str,
        producer: str,
        param: str | None = None,
        reason: str | None = None,
        details: tuple[str, ...] = (),
    ) -> DiagnosticRecord:
        return self.add(
            record_from_exception(
                device_id,
                error,
                stage=stage,
                producer=producer,
                param=param,
                reason=reason,
                details=details,
            )
        )

    def write_ticket(self, target: str | os.PathLike[str] | TextIO, record: DiagnosticRecord) -> str:
        """Write the ticket text and return exactly what was written."""
        text = render_ticket(record)
        if hasattr(target, "write"):
            target.write(text)
        else:
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(text)
        return text


@contextmanager
def diagnostic_span(
    recorder: DiagnosticRecorder,
    device_id: str,
    *,
    stage: str,
    producer: str,
) -> Iterator[None]:
    """Observe a producer call, recording a redacted failure and re-raising.

    On success nothing is recorded (the caller records the outcome with its own
    context); on failure the original exception is re-raised unchanged after a
    shared record is captured. The exception chain is never modified.
    """
    try:
        yield
    except BaseException as error:
        recorder.failure(device_id, error, stage=stage, producer=producer)
        raise


def observe_parse_uri(
    recorder: DiagnosticRecorder,
    device_id: str,
    uri: str,
    **parse_kwargs: Any,
) -> Any:
    """Parse an otpauth URI through a recorder, returning the OTP on success.

    Both the success and failure paths produce a shared record. On failure the
    original exception propagates with its chain intact. ``uri`` is only passed
    to :func:`pyotp.parse_uri` and is never copied into the record.
    """
    from . import parse_uri

    try:
        otp = parse_uri(uri, **parse_kwargs)
    except BaseException as error:
        recorder.failure(device_id, error, stage=STAGE.PARSE, producer="pyotp.parse_uri")
        raise
    recorder.success(device_id, stage=STAGE.PARSE, producer="pyotp.parse_uri")
    return otp
