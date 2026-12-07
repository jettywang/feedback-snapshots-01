"""Independent Excel serial-date time model.

The reference timeline is built from plain :mod:`datetime` arithmetic only.
No function from :mod:`xlrd.xldate` is used here, so the model stays an
independent oracle that the xlrd read path can be regressed against.

Excel has two serial epochs:

* 1900 system (``datemode == 0``): day 1 is 1900-01-01, but Excel keeps the
  Lotus 1-2-3 fiction that 1900 was a leap year. Serial 60 names the
  non-existent date 1900-02-29 and has no Gregorian meaning.
* 1904 system (``datemode == 1``): day 0 is 1904-01-01 and there is no fake
  leap day; negative serials name dates before the epoch.
"""

from datetime import datetime, timedelta

DATEMODE_1900 = 0
DATEMODE_1904 = 1

# A serial at or above 60 in the 1900 system lands after the fake leap day,
# so the continuous base is 1899-12-30. Earlier serials use 1899-12-31.
EPOCH_1900 = datetime(1899, 12, 30)
EPOCH_1900_EARLY = datetime(1899, 12, 31)
EPOCH_1904 = datetime(1904, 1, 1)

FAKE_LEAP_SERIAL = 60.0

SECONDS_PER_DAY = 86400.0
MICROSECONDS_PER_DAY = 86400.0 * 1000000.0


def serial_from_datetime(moment, datemode):
    """Return the Excel serial for ``moment`` under ``datemode``."""
    if datemode == DATEMODE_1904:
        epoch = EPOCH_1904
    elif datemode == DATEMODE_1900:
        epoch = EPOCH_1900
    else:
        raise ValueError("unknown datemode %r" % (datemode,))
    delta = moment - epoch
    return delta.days + (
        delta.seconds * 1000000 + delta.microseconds
    ) / MICROSECONDS_PER_DAY


def datetime_from_serial(serial, datemode):
    """Inverse of :func:`serial_from_datetime` for interpretable serials.

    :raises ValueError: for the un-interpretable 1900-system serial 60 and
        for negative 1900-system serials.
    """
    if datemode == DATEMODE_1904:
        return EPOCH_1904 + timedelta(days=float(serial))
    if datemode != DATEMODE_1900:
        raise ValueError("unknown datemode %r" % (datemode,))
    if serial < 0:
        raise ValueError("negative serial %r has no 1900-system meaning" % serial)
    if int(serial) == FAKE_LEAP_SERIAL:
        raise ValueError(
            "serial %r is the fictional 1900-02-29; no Gregorian date exists"
            % serial
        )
    epoch = EPOCH_1900_EARLY if serial < FAKE_LEAP_SERIAL else EPOCH_1900
    return epoch + timedelta(days=float(serial))


def is_time_only(serial):
    """True when the serial has no whole-day component."""
    return 0.0 <= serial < 1.0
