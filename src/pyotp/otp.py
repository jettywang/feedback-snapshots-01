from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from typing import Any, ClassVar

from .diagnostics import PARAM, STAGE
from .exceptions import PyOTPValueError

_PRODUCER = "pyotp.OTP"


class OTP:
    """
    Base class for OTP handlers.

    The Base32 secret and its decoded length are validated at construction.
    Subclasses can override ``min_secret_length_bits`` to adjust the minimum decoded secret length.
    """

    min_secret_length_bits: ClassVar[int] = 112

    def __init__(
        self,
        s: str,
        *,
        digits: int = 6,
        digest: Any = hashlib.sha1,
        name: str | None = None,
        issuer: str | None = None,
    ) -> None:
        self.digits = digits
        if not 6 <= digits <= 10:
            raise PyOTPValueError(
                "digits must be between 6 and 10",
                stage=STAGE.CONSTRUCT,
                param=PARAM.DIGITS,
                reason="digits_constructor_range",
                producer=_PRODUCER,
            )
        self.digest = digest
        if digest in [hashlib.md5, hashlib.shake_128]:
            raise PyOTPValueError(
                "selected digest function must generate digest size greater than or equals to 18 bytes",
                stage=STAGE.CONSTRUCT,
                param=PARAM.ALGORITHM,
                reason="unsupported_digest",
                producer=_PRODUCER,
            )
        self.secret = s
        self.name = name or "Secret"
        self.issuer = issuer
        # Validate the Base32 encoding and decoded key length before use.
        self.byte_secret()

    def generate_otp(self, input: int) -> str:
        """
        :param input: the HMAC counter value to use as the OTP input.
            Usually either the counter, or the computed integer based on the Unix timestamp
        """
        if input < 0:
            raise PyOTPValueError(
                "input must be positive integer",
                stage=STAGE.GENERATION,
                param=PARAM.INPUT,
                reason="negative_input",
                producer=_PRODUCER,
            )
        hasher = hmac.new(self.byte_secret(), self.int_to_bytestring(input), self.digest)
        if hasher.digest_size < 18:
            raise PyOTPValueError(
                "digest size is lower than 18 bytes, which will trigger error on otp generation",
                stage=STAGE.GENERATION,
                param=PARAM.ALGORITHM,
                reason="digest_too_small",
                producer=_PRODUCER,
            )
        hmac_hash = bytearray(hasher.digest())
        offset = hmac_hash[-1] & 0xF
        code = (
            (hmac_hash[offset] & 0x7F) << 24
            | (hmac_hash[offset + 1] & 0xFF) << 16
            | (hmac_hash[offset + 2] & 0xFF) << 8
            | (hmac_hash[offset + 3] & 0xFF)
        )
        str_code = str(10_000_000_000 + (code % 10**self.digits))
        return str_code[-self.digits :]

    def byte_secret(self) -> bytes:
        """Decode the secret and enforce ``min_secret_length_bits`` (112 bits by default).

        See NIST SP 800-63B-4, sections 3.1.4.1 and 3.1.4.2:
        https://pages.nist.gov/800-63-4/sp800-63b.html
        """
        secret = self.secret
        missing_padding = len(secret) % 8
        if missing_padding != 0:
            secret += "=" * (8 - missing_padding)
        try:
            decoded = base64.b32decode(secret, casefold=True)
        except (binascii.Error, ValueError) as error:
            raise PyOTPValueError(
                "Secret is not valid Base32",
                stage=STAGE.CONSTRUCT,
                param=PARAM.SECRET,
                reason="invalid_base32_secret",
                producer=_PRODUCER,
            ) from error
        if len(decoded) * 8 < self.min_secret_length_bits:
            raise PyOTPValueError(
                f"Secrets must be at least {self.min_secret_length_bits} bits after decoding",
                stage=STAGE.CONSTRUCT,
                param=PARAM.SECRET,
                reason="secret_too_short",
                producer=_PRODUCER,
                details=(f"min_secret_length_bits={self.min_secret_length_bits}",),
            )
        return decoded

    @staticmethod
    def int_to_bytestring(i: int, *, padding: int = 8) -> bytes:
        """
        Turns an integer to the OATH specified
        bytestring, which is fed to the HMAC
        along with the secret
        """
        result = bytearray()
        while i != 0:
            result.append(i & 0xFF)
            i >>= 8
        # It's necessary to convert the final result from bytearray to bytes
        # because the hmac functions in python 2.6 and 3.3 don't work with
        # bytearray
        return bytes(reversed(result.ljust(padding, b"\0")))
