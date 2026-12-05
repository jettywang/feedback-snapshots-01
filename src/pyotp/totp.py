from __future__ import annotations

import calendar
import datetime
import enum
import hashlib
import logging
import time
from dataclasses import dataclass
from typing import Any, Protocol

from . import utils
from .exceptions import OTPVerificationError
from .otp import OTP

logger = logging.getLogger(__name__)

_TIMESTAMP_LIMIT = 253402300800  # 10000-01-01 00:00:00 UTC, exclusive.


class ConfirmationStatus(str, enum.Enum):
    """Outcome of handing a matched timecode to a caller-provided atomic store."""

    CONFIRMED = "confirmed"
    SUPERSEDED = "superseded"
    UNCERTAIN = "uncertain"


class TimecodeStore(Protocol):
    """
    Atomic storage for confirmed TOTP timecodes.

    Implementations must compare ``timecode`` with the last confirmed timecode
    for ``device`` and update it only when ``timecode`` is greater. The update
    and comparison must be atomic so concurrent requests cannot both confirm
    the same timecode. Implementations should persist ``request_id`` alongside
    the timecode so callers can reconcile an uncertain receipt later.
    """

    def confirm(self, *, device: str, timecode: int, request_id: str) -> ConfirmationStatus | bool | None:
        """
        Atomically compare ``timecode`` with the last confirmed timecode for ``device``.

        :returns: :attr:`ConfirmationStatus.CONFIRMED` or ``True`` when the store
            advanced the device's timecode; :attr:`ConfirmationStatus.SUPERSEDED`
            or ``False`` when a newer or equal timecode is already stored; or
            :attr:`ConfirmationStatus.UNCERTAIN` or ``None`` when the outcome
            cannot be determined
        """


@dataclass(frozen=True)
class ConfirmationResult:
    """A verified TOTP timecode and the atomic store's decision about it."""

    device: str
    timecode: int
    request_id: str
    status: ConfirmationStatus

    @property
    def matched_timecode(self) -> int:
        """The actual timecode matched by the OTP within the allowed window."""
        return self.timecode

    @property
    def confirmed(self) -> bool:
        """Whether the atomic store confirmed this timecode."""
        return self.allowed

    @property
    def allowed(self) -> bool:
        """Whether the caller may treat this request as confirmed."""
        return self.status is ConfirmationStatus.CONFIRMED

    def __bool__(self) -> bool:
        return self.allowed


def _normalize_confirmation(reply: object) -> ConfirmationStatus:
    if isinstance(reply, ConfirmationStatus) and reply is not ConfirmationStatus.UNCERTAIN:
        return reply
    if reply is True:
        return ConfirmationStatus.CONFIRMED
    if reply is False:
        return ConfirmationStatus.SUPERSEDED
    if isinstance(reply, str):
        try:
            return ConfirmationStatus(reply.lower())
        except ValueError:
            pass
    return ConfirmationStatus.UNCERTAIN


class TOTP(OTP):
    """
    Handler for time-based OTP counters.
    """

    def __init__(
        self,
        s: str,
        *,
        digits: int = 6,
        digest: Any = None,
        name: str | None = None,
        issuer: str | None = None,
        interval: int = 30,
    ) -> None:
        """
        :param s: secret in base32 format
        :param digits: number of digits in the OTP, from 6 to 10
        :param digest: digest function to use in the HMAC (expected to be SHA1)
        :param name: account name
        :param issuer: issuer
        :param interval: the time interval in seconds, greater than 0 and at most 120. Defaults to 30.

        See `NIST SP 800-63B-4 section 3.1.4.1
        <https://pages.nist.gov/800-63-4/sp800-63b.html>`_.
        """
        if digest is None:
            digest = hashlib.sha1
        elif digest in [hashlib.md5, hashlib.shake_128]:
            raise ValueError("selected digest function must generate digest size greater than or equals to 18 bytes")

        # NIST SP 800-63B-4 section 3.1.4.1 requires a new nonce at least every two minutes.
        if not 0 < interval <= 120:
            raise ValueError("interval must be positive and at most 120 seconds")
        self.interval = interval
        super().__init__(s=s, digits=digits, digest=digest, name=name, issuer=issuer)

    def at(self, for_time: int | float | datetime.datetime, *, counter_offset: int = 0) -> str:
        """
        Accepts a Unix timestamp (int or float) or a datetime object.

        Unix timestamps are measured in seconds since 1970-01-01 00:00:00 UTC.
        Prefer Unix timestamps or timezone-aware UTC datetimes. Naive
        datetimes are interpreted as local time, respecting ``fold``.

        To get the time until the next timecode change (seconds until the current OTP expires), use this instead:

        .. code:: python

            totp = pyotp.TOTP(...)
            time_remaining = totp.interval - time.time() % totp.interval

        :param for_time: the time to generate an OTP for
        :param counter_offset: the amount of ticks to add to the time counter
        :returns: OTP value
        :raises ValueError: if for_time is before the Unix epoch or after year 9999 in UTC
        """
        return self.generate_otp(self.timecode(for_time) + counter_offset)

    def now(self) -> str:
        """
        Generate the current time OTP

        :returns: OTP value
        :raises ValueError: if the current time is before the Unix epoch or after year 9999 in UTC
        """
        return self.generate_otp(self.timecode(time.time()))

    def verify(
        self, otp: str, *, for_time: int | float | datetime.datetime | None = None, valid_window: int = 0
    ) -> bool:
        """
        Verifies the OTP passed in against the current time OTP.

        Unix timestamps are measured in seconds since 1970-01-01 00:00:00 UTC.
        Prefer Unix timestamps or timezone-aware UTC datetimes. Naive
        datetimes are interpreted as local time, respecting ``fold``.

        :param otp: the OTP to check against
        :param for_time: Unix timestamp (int or float) or datetime to check OTP at (defaults to now)
        :param valid_window: extends the validity to this many counter ticks before and after the current one
        :returns: True if verification succeeded, False otherwise
        :raises ValueError: if for_time is before the Unix epoch or after year 9999 in UTC
        """
        if for_time is None:
            for_time = time.time()

        timecode = self.timecode(for_time)

        if valid_window:
            for i in range(-valid_window, valid_window + 1):
                if utils.strings_equal(str(otp), str(self.generate_otp(timecode + i))):
                    return True
            return False

        return utils.strings_equal(str(otp), str(self.generate_otp(timecode)))

    def verify_and_get_timecode(
        self, otp: str, *, for_time: int | float | datetime.datetime | None = None, valid_window: int = 0
    ) -> int:
        """
        Verifies the OTP passed in against the current time OTP and returns the matching timecode.

        .. caution::

            Note the signature difference between this method and :meth:`verify`:
            this method raises :class:`~pyotp.exceptions.OTPVerificationError`
            on an OTP mismatch, while :meth:`verify` returns ``False``.

        This is useful when callers need to prevent TOTP reuse. An
        application can store the timecode from the last successful
        authentication and reject future OTPs whose matching timecode
        is not greater than the stored one.

        Unix timestamps are measured in seconds since 1970-01-01 00:00:00 UTC.
        Prefer Unix timestamps or timezone-aware UTC datetimes. Naive
        datetimes are interpreted as local time, respecting ``fold``.

        :param otp: the OTP to check against
        :param for_time: Unix timestamp (int or float) or datetime to check OTP at (defaults to now)
        :param valid_window: extends the validity to this counter ticks before and after the current one
        :returns: matching timecode if verification succeeded
        :raises pyotp.exceptions.OTPVerificationError: if the OTP does not match within the valid window
        :raises ValueError: if valid_window is negative or for_time is before the Unix epoch or after year 9999 in UTC
        """
        if for_time is None:
            for_time = time.time()

        if valid_window < 0:
            raise ValueError("valid_window cannot be negative")

        timecode = self.timecode(for_time)
        for i in range(-valid_window, valid_window + 1):
            if utils.strings_equal(str(otp), str(self.generate_otp(timecode + i))):
                return timecode + i
        raise OTPVerificationError("OTP verification failed")

    def verify_and_confirm(
        self,
        otp: str,
        *,
        device: str,
        store: TimecodeStore,
        request_id: str,
        for_time: int | float | datetime.datetime | None = None,
        valid_window: int = 0,
    ) -> ConfirmationResult:
        """
        Verifies the OTP and atomically confirms its matching timecode for a device.

        This is the optional stateful counterpart to :meth:`verify_and_get_timecode`.
        It verifies the OTP within the allowed window, then passes the actual
        matching timecode to ``store``. The store is responsible for atomically
        advancing the last confirmed timecode for ``device``; a timecode is
        accepted only if it is greater than the previously confirmed one.

        The ``request_id`` is handed to the store so that an application can
        reconcile an uncertain store receipt by looking the request up later.
        It is never written to logs.

        .. caution::

            Always gate authentication on :attr:`ConfirmationResult.allowed`
            (or the result's truth value). A result with
            :attr:`ConfirmationStatus.UNCERTAIN` means the store may or may not
            have accepted the timecode and must not grant access. A result with
            :attr:`ConfirmationStatus.SUPERSEDED` means a newer timecode was
            already confirmed.

        Unix timestamps are measured in seconds since 1970-01-01 00:00:00 UTC.
        Naive datetimes are interpreted as local time, respecting ``fold``.

        :param otp: the OTP to check against
        :param device: caller-defined stable identifier for the credential's device
        :param store: atomic storage implementing :class:`TimecodeStore`
        :param request_id: caller's existing request identifier, stored for reconciliation
        :param for_time: Unix timestamp (int or float) or datetime to check OTP at (defaults to now)
        :param valid_window: extends the validity to this many counter ticks before and after the current one
        :returns: the actual matching timecode and the store's confirmation decision
        :raises pyotp.exceptions.OTPVerificationError: if the OTP does not match within the valid window
        :raises ValueError: if valid_window is negative or for_time is invalid
        """
        if for_time is None:
            for_time = time.time()

        if valid_window < 0:
            raise ValueError("valid_window cannot be negative")

        matched_timecode = self.verify_and_get_timecode(otp, for_time=for_time, valid_window=valid_window)

        try:
            if callable(getattr(store, "confirm", None)):
                reply = store.confirm(device=device, timecode=matched_timecode, request_id=request_id)
            elif callable(store):
                reply = store(device=device, timecode=matched_timecode, request_id=request_id)
            else:
                reply = None
            status = _normalize_confirmation(reply)
        except Exception:
            # The store may have committed before its reply was lost. Do not grant
            # access; the caller can reconcile using request_id.
            logger.warning("device %s timecode %d", device, matched_timecode)
            status = ConfirmationStatus.UNCERTAIN
        else:
            logger.info("device %s timecode %d", device, matched_timecode)

        return ConfirmationResult(device=device, timecode=matched_timecode, request_id=request_id, status=status)

    def provisioning_uri(self, name: str | None = None, *, issuer_name: str | None = None, **kwargs: Any) -> str:
        """
        Returns the provisioning URI for the OTP.  This can then be
        encoded in a QR Code and used to provision an OTP app like
        Google Authenticator.

        See also:
            https://github.com/google/google-authenticator/wiki/Key-Uri-Format

        """
        return utils.build_uri(
            self.secret,
            name if name else self.name,
            issuer=issuer_name if issuer_name else self.issuer,
            algorithm=self.digest().name,
            digits=self.digits,
            period=self.interval,
            **kwargs,
        )

    def timecode(self, for_time: int | float | datetime.datetime) -> int:
        """
        Converts a Unix timestamp (int or float) or a datetime object
        to the corresponding counter value (timecode).

        Unix timestamps are measured in seconds since 1970-01-01 00:00:00 UTC.
        Prefer Unix timestamps or timezone-aware UTC datetimes. Naive
        datetimes are interpreted as local time, using ``fold`` to
        distinguish repeated clock times. Subsecond precision is ignored.

        :raises ValueError: if for_time is before the Unix epoch or after year 9999 in UTC
        """
        error_message = "for_time must be at or after the Unix epoch and before year 10000 UTC"
        timestamp: int | float
        if isinstance(for_time, datetime.datetime):
            try:
                if for_time.tzinfo:
                    timestamp = calendar.timegm(for_time.utctimetuple())
                else:
                    # Preserve whole-second behavior without discarding fold.
                    timestamp = for_time.replace(microsecond=0).timestamp()
            except (OverflowError, OSError, ValueError) as error:
                raise ValueError(error_message) from error
        else:
            timestamp = for_time
        if not 0 <= timestamp < _TIMESTAMP_LIMIT:
            raise ValueError(error_message)
        return int(int(timestamp) / self.interval)
