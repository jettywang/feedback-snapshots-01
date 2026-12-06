# mypy: implicit-reexport
from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from re import split
from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

from . import contrib
from .compat import random
from .diagnostics import (
    OUTCOME,
    PARAM,
    REASON_MESSAGES,
    SHARED_FIELDS,
    STAGE,
    DiagnosticRecord,
    DiagnosticRecorder,
    diagnostic_span,
    observe_parse_uri,
    record_from_exception,
    render_ticket,
)
from .exceptions import OTPVerificationError, PyOTPError, PyOTPValueError
from .hotp import HOTP
from .otp import OTP
from .totp import TOTP

_PARSE_PRODUCER = "pyotp.parse_uri"


def _parse_error(message: str, *, param: str, reason: str, details: tuple[str, ...] = ()) -> PyOTPValueError:
    """Build a parse-stage rejection carrying the shared diagnostic fields."""
    return PyOTPValueError(
        message,
        stage=STAGE.PARSE,
        param=param,
        reason=reason,
        producer=_PARSE_PRODUCER,
        details=details,
    )


def random_base32(length: int = 32, chars: Sequence[str] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") -> str:
    # Note: the otpauth scheme DOES NOT use base32 padding for secret lengths not divisible by 8.
    # Some third-party tools have bugs when dealing with such secrets.
    # We might consider warning the user when generating a secret of length not divisible by 8.
    if length < 32:
        raise ValueError("Secrets should be at least 160 bits")

    return "".join(random.choice(chars) for _ in range(length))


def random_hex(length: int = 40, chars: Sequence[str] = "ABCDEF0123456789") -> str:
    if length < 40:
        raise ValueError("Secrets should be at least 160 bits")
    return random_base32(length=length, chars=chars)


def parse_uri(uri: str, *, hotp_factory: Callable[..., HOTP] = HOTP, totp_factory: Callable[..., TOTP] = TOTP) -> OTP:
    """
    Parses the provisioning URI for the OTP; works for either TOTP or HOTP.

    See also:
        https://github.com/google/google-authenticator/wiki/Key-Uri-Format

    :param uri: the hotp/totp URI to parse
    :param hotp_factory: factory for HOTP URIs, defaults to :class:`~pyotp.hotp.HOTP`
    :param totp_factory: factory for TOTP URIs, defaults to :class:`~pyotp.totp.TOTP`
    :returns: OTP object
    """

    # Secret (to be filled in later)
    secret = None

    # Encoder (to be filled in later)
    encoder = None

    # Digits (to be filled in later)
    digits = None

    # Data we'll parse to the correct constructor
    otp_data: dict[str, Any] = {}

    # Parse the URI structure first, then unquote individual components.
    # Unquoting the whole URI before splitting the label would turn an
    # encoded colon (%3A) inside the issuer or account name into a literal
    # ":" and mis-parse the issuer:account separator (see GitHub issue #174).
    parsed_uri = urlparse(uri)

    if parsed_uri.scheme != "otpauth":
        raise _parse_error("Not an otpauth URI", param=PARAM.SCHEME, reason="not_otpauth_scheme")

    # Parse issuer/accountname info. The label uses a literal ":" as the
    # issuer:account separator; a percent-encoded "%3A" is a colon that is
    # part of the issuer or account name, not a separator. Split on the
    # literal ":" while the components are still percent-encoded, then
    # unquote each component on its own.
    accountinfo_parts = split(":", parsed_uri.path[1:], maxsplit=1)
    if len(accountinfo_parts) == 1:
        otp_data["name"] = unquote(accountinfo_parts[0])
    else:
        otp_data["issuer"] = unquote(accountinfo_parts[0])
        otp_data["name"] = unquote(accountinfo_parts[1])

    # Parse values
    security_parameters = {"secret", "issuer", "algorithm", "encoder", "digits", "period", "counter"}
    seen_parameters: set[str] = set()
    parameter_category = {
        "secret": PARAM.SECRET,
        "issuer": PARAM.ISSUER,
        "algorithm": PARAM.ALGORITHM,
        "encoder": PARAM.ENCODER,
        "digits": PARAM.DIGITS,
        "period": PARAM.PERIOD,
        "counter": PARAM.COUNTER,
    }

    def _parse_int(value: str, *, param: str) -> int:
        try:
            return int(value)
        except ValueError as error:
            raise _parse_error(
                f"Invalid value for {param}, must be an integer",
                param=param,
                reason="non_integer_parameter",
            ) from error

    for key, value in parse_qsl(parsed_uri.query, keep_blank_values=True):
        if key in security_parameters:
            if key in seen_parameters:
                raise _parse_error(
                    f"Duplicate {key} parameter",
                    param=parameter_category[key],
                    reason="duplicate_parameter",
                    details=(f"parameter={key}",),
                )
            seen_parameters.add(key)
        if not value:
            continue
        if key == "secret":
            secret = value
        elif key == "issuer":
            if "issuer" in otp_data and otp_data["issuer"] is not None and otp_data["issuer"] != value:
                raise _parse_error(
                    "If issuer is specified in both label and parameters, it should be equal.",
                    param=PARAM.ISSUER,
                    reason="issuer_mismatch",
                )
            otp_data["issuer"] = value
        elif key == "algorithm":
            if value == "SHA1":
                otp_data["digest"] = hashlib.sha1
            elif value == "SHA256":
                otp_data["digest"] = hashlib.sha256
            elif value == "SHA512":
                otp_data["digest"] = hashlib.sha512
            else:
                raise _parse_error(
                    "Invalid value for algorithm, must be SHA1, SHA256 or SHA512",
                    param=PARAM.ALGORITHM,
                    reason="invalid_algorithm",
                )
        elif key == "encoder":
            encoder = value
        elif key == "digits":
            digits = _parse_int(value, param=PARAM.DIGITS)
            otp_data["digits"] = digits
        elif key == "period":
            otp_data["interval"] = _parse_int(value, param=PARAM.PERIOD)
        elif key == "counter":
            otp_data["initial_count"] = _parse_int(value, param=PARAM.COUNTER)

    if encoder != "steam" and digits is not None and digits not in [6, 7, 8]:
        raise _parse_error("Digits may only be 6, 7, or 8", param=PARAM.DIGITS, reason="digits_out_of_range")

    if not secret:
        raise _parse_error("No secret found in URI", param=PARAM.SECRET, reason="missing_secret")

    # Create objects. Constructor/business rejections propagate with their own
    # metadata and full exception chain; the parsed otp_data configuration is
    # passed through unchanged.
    if encoder == "steam":
        return contrib.Steam(secret, **otp_data)
    if parsed_uri.netloc == "totp":
        return totp_factory(secret, **otp_data)
    elif parsed_uri.netloc == "hotp":
        return hotp_factory(secret, **otp_data)

    raise _parse_error("Not a supported OTP type", param=PARAM.TYPE, reason="unsupported_otp_type")
