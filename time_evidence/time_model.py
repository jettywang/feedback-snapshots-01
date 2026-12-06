"""Exact conversion rules for the registry timestamps under examination.

Three evidence classes are covered:

1. REGF base-block header last-written time: 8-byte FILETIME at header 0x0C.
2. NK key last-write time: 8-byte FILETIME at the NK record offset 0x04.
3. Application setting value times: application-defined encodings stored in
   VK value data (REG_QWORD / REG_BINARY / REG_SZ / REG_DWORD, ...).

FILETIME is a count of 100-nanosecond intervals (10^7 per second) since
1601-01-01 00:00:00 UTC.  python-registry's parse_windows_timestamp() rounds
to whole microseconds with ROUND_HALF_EVEN and returns a *naive* datetime
that represents the UTC wall clock.  This module keeps the raw tick count as
the authoritative evidence and only uses the library value as a cross-check.
"""

from __future__ import annotations

import datetime as _dt
from decimal import Decimal, ROUND_HALF_EVEN

TICKS_PER_SECOND = 10_000_000
TICKS_PER_MICROSECOND = 10
FILETIME_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)
UNIX_EPOCH = _dt.datetime(1970, 1, 1, tzinfo=_dt.timezone.utc)
# FILETIME ticks corresponding to 1970-01-01T00:00:00Z.
FILETIME_TO_UNIX_OFFSET_TICKS = 116_444_736_000_000_000

# Deterministic anchor: the single displayed second shared by the fixture
# tick keys and the multi-source application setting times.
ANCHOR_UTC = _dt.datetime(2026, 12, 7, 0, 37, 0, tzinfo=_dt.timezone.utc)
# The offline machine is configured as China Standard Time (UTC+8), no DST.
MACHINE_TZ_BIAS_MINUTES = -480
ANCHOR_LOCAL_NAIVE = ANCHOR_UTC.astimezone(
    _dt.timezone(_dt.timedelta(minutes=-MACHINE_TZ_BIAS_MINUTES))
).replace(tzinfo=None)


def filetime_ticks_from_utc(moment: _dt.datetime) -> int:
    """Return the exact FILETIME tick count for a timezone-aware datetime."""
    if moment.tzinfo is None:
        raise ValueError("filetime_ticks_from_utc requires a timezone-aware datetime")
    moment = moment.astimezone(_dt.timezone.utc)
    delta = moment - FILETIME_EPOCH
    microseconds = (
        (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
    )
    return microseconds * TICKS_PER_MICROSECOND


def unix_seconds_from_utc(moment: _dt.datetime) -> int:
    """Return whole Unix seconds for a timezone-aware datetime."""
    if moment.tzinfo is None:
        raise ValueError("unix_seconds_from_utc requires a timezone-aware datetime")
    moment = moment.astimezone(_dt.timezone.utc)
    delta = moment - UNIX_EPOCH
    return delta.days * 86_400 + delta.seconds


ANCHOR_TICKS = filetime_ticks_from_utc(ANCHOR_UTC)
ANCHOR_UNIX_SECONDS = unix_seconds_from_utc(ANCHOR_UTC)


def filetime_exact(ticks: int) -> dict:
    """Decode FILETIME ticks without precision loss.

    Returns the exact UTC instant rendered with 7 fractional digits
    (100 ns resolution), the floor-to-second ISO string, the microsecond
    floor datetime and the trailing 100 ns digit that python-registry's
    microsecond rounding can drop or carry.
    """
    ticks = int(ticks)
    total_microseconds = ticks // TICKS_PER_MICROSECOND
    trailing_ticks = ticks % TICKS_PER_MICROSECOND  # 0..9 units of 100 ns
    dt_floor_us = FILETIME_EPOCH + _dt.timedelta(microseconds=total_microseconds)
    micro = dt_floor_us.microsecond
    exact_iso = (
        dt_floor_us.strftime("%Y-%m-%dT%H:%M:%S")
        + f".{micro:06d}{trailing_ticks}Z"
    )
    second_floor = dt_floor_us.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "raw_ticks": ticks,
        "utc_exact_100ns": exact_iso,
        "utc_second_floor": second_floor,
        "utc_microsecond_floor_iso": dt_floor_us.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "trailing_100ns_digit": trailing_ticks,
        "precision": "100ns (7 fractional digits)",
    }


def python_registry_filetime_datetime(ticks: int) -> _dt.datetime:
    """The naive datetime returned by python-registry for a FILETIME qword."""
    from Registry.RegistryParse import parse_windows_timestamp

    return parse_windows_timestamp(int(ticks))


def round_filetime_to_second_half_even(ticks: int) -> str:
    """Asset-style rounding of a FILETIME instant to the nearest second.

    Uses ROUND_HALF_EVEN like python-registry's timestamp helper, but at
    second resolution.  This is the display rule that can carry a tick at
    .9999999 into the next second even though floor display stays put.
    """
    seconds = Decimal(int(ticks)) / Decimal(TICKS_PER_SECOND)
    rounded = int(seconds.quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))
    return filetime_exact(rounded * TICKS_PER_SECOND)["utc_second_floor"]


def unix_seconds_to_utc_iso(seconds: int) -> dict:
    moment = UNIX_EPOCH + _dt.timedelta(seconds=int(seconds))
    return {
        "raw_integer": int(seconds),
        "utc_exact": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "utc_second_floor": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "precision": "1s",
    }


def unix_millis_to_utc_iso(millis: int) -> dict:
    moment = UNIX_EPOCH + _dt.timedelta(milliseconds=int(millis))
    return {
        "raw_integer": int(millis),
        "utc_exact": moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "utc_second_floor": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "precision": "1ms",
    }


def local_naive_to_utc(local_naive: _dt.datetime, bias_minutes: int) -> _dt.datetime:
    """Convert a naive local wall-clock time using Windows TZ Bias.

    Windows stores Bias such that UTC = local + Bias (Bias is negative for
    positive-offset zones, e.g. -480 for UTC+8).
    """
    return local_naive + _dt.timedelta(minutes=int(bias_minutes))


def parse_wall_string(text: str) -> _dt.datetime | None:
    """Parse the second-precision wall-clock strings used by the fixtures."""
    text = text.strip()
    candidates = (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y/%m/%d %H:%M",
    )
    for fmt in candidates:
        try:
            parsed = _dt.datetime.strptime(text, fmt)
        except ValueError:
            continue
        if parsed.tzinfo is not None:
            return parsed.replace(tzinfo=None).astimezone(_dt.timezone.utc).replace(
                tzinfo=None
            )
        return parsed
    return None


def parse_systemtime_blob(blob: bytes) -> dict:
    """Decode a 16-byte REG_BINARY SYSTEMTIME (8 little-endian WORDs).

    Never raises on untrusted hive bytes: structural length is reported via
    ``ok`` and field plausibility via ``plausible`` so callers can treat
    arbitrary 16-byte blobs as non-timestamps.
    """
    import struct

    if len(blob) < 16:
        return {"ok": False, "plausible": False,
                "reason": f"SYSTEMTIME blob is {len(blob)} bytes, need 16"}
    year, month, day_of_week, day, hour, minute, second, millis = struct.unpack_from(
        "<8H", blob, 0
    )
    result = {
        "ok": True,
        "plausible": False,
        "year": year,
        "month": month,
        "day_of_week": day_of_week,
        "day": day,
        "hour": hour,
        "minute": minute,
        "second": second,
        "millisecond": millis,
        "absolute": year != 0,
        "naive_local": None,
    }
    # A real SYSTEMTIME either uses year=0 for a recurring rule (with valid
    # month/day-of-week/day fields) or a plausible absolute calendar date.
    calendar_ok = (
        1 <= month <= 12
        and 0 <= day_of_week <= 6
        and 1 <= day <= 31
        and 0 <= hour <= 23
        and 0 <= minute <= 59
        and 0 <= second <= 59
        and 0 <= millis <= 999
    )
    if not calendar_ok:
        return result
    if year == 0:
        result["plausible"] = True
        return result
    if not (1601 <= year <= 9999):
        return result
    try:
        result["naive_local"] = _dt.datetime(
            year, month, day, hour, minute, second, millis * 1000
        )
    except ValueError:
        return result
    result["plausible"] = True
    return result


def asset_second_display(utc_iso_like: str) -> str:
    """Simulate the asset system's 'display to the second' (UTC floor)."""
    return utc_iso_like[:19].replace("T", " ") + " UTC"
