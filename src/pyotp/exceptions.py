from __future__ import annotations

from typing import Any


class PyOTPError(Exception):
    """Base class for PyOTP-specific errors."""


class DiagnosticError:
    """Mixin giving an exception structured, redacted diagnostic metadata.

    The metadata only names the stage, parameter category and reason code. It
    never carries the URI, secret, or any user-provided value, so support
    tooling can project it straight into a shared record.
    """

    __pyotp_diagnostic__: dict[str, Any]

    def _set_diagnostic(
        self,
        *,
        stage: str,
        param: str,
        reason: str,
        producer: str,
        details: tuple[str, ...] = (),
    ) -> None:
        self.__pyotp_diagnostic__ = {
            "stage": stage,
            "param": param,
            "reason": reason,
            "producer": producer,
            "details": tuple(details),
        }


class PyOTPValueError(DiagnosticError, ValueError):
    """A :class:`ValueError` carrying shared diagnostic field metadata.

    It remains a plain :class:`ValueError`, so existing ``except ValueError``
    call sites and message-based assertions keep working while support code can
    read the structured reason without parsing the message.
    """

    def __init__(
        self,
        message: str,
        *,
        stage: str,
        param: str,
        reason: str,
        producer: str,
        details: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self._set_diagnostic(stage=stage, param=param, reason=reason, producer=producer, details=details)


class OTPVerificationError(DiagnosticError, PyOTPError):
    """Raised when an OTP does not match any permitted counter."""

    def __init__(
        self,
        message: str,
        *,
        stage: str = "verification",
        param: str = "otp",
        reason: str = "verification_failed",
        producer: str = "pyotp.TOTP.verify_and_get_timecode",
        details: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self._set_diagnostic(stage=stage, param=param, reason=reason, producer=producer, details=details)
