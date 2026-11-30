"""Fixed-clock control that works around freezegun#348.

Two freezegun quirks are neutralized:
  * an aware datetime must be frozen together with a matching ``tz_offset`` or
    datetime.now() and time.localtime() disagree on the wall hour;
  * freezegun cannot vary the zone abbreviation (tm_zone), so we patch
    fake_localtime to report the offset/abbreviation in force at the instant.
File ctime is also driven by the frozen clock so rotation names are stable.
"""

import contextlib
import datetime as dt
import time
import freezegun
import freezegun.api
import loguru._file_sink as file_sink


class FixedClock:
    def __init__(self):
        self.zone = "UTC"
        self.offset = 0
        self.isdst = 0
        self.ctimes = {}
        self._orig_localtime = freezegun.api.fake_localtime
        self._orig_get_ctime = file_sink.get_ctime
        self._orig_set_ctime = file_sink.set_ctime

    def _fake_localtime(self, t=None):
        struct = self._orig_localtime(t)
        values = [
            struct.tm_year, struct.tm_mon, struct.tm_mday, struct.tm_hour,
            struct.tm_min, struct.tm_sec, struct.tm_wday, struct.tm_yday,
            self.isdst, self.zone, self.offset,
        ]
        return time.struct_time(values)

    def _get_ctime(self, path):
        if path not in self.ctimes:
            self.ctimes[path] = time.time()
        return self.ctimes[path]

    def _set_ctime(self, path, value):
        self.ctimes[path] = value

    @contextlib.contextmanager
    def freeze(self, naive_wall, offset, abbrev, isdst):
        tz = dt.timezone(dt.timedelta(seconds=offset), abbrev)
        aware = naive_wall.replace(tzinfo=tz)
        self.zone, self.offset, self.isdst = abbrev, offset, isdst
        with freezegun.freeze_time(aware, tz_offset=dt.timedelta(seconds=offset)):
            freezegun.api.fake_localtime = self._fake_localtime
            file_sink.get_ctime = self._get_ctime
            file_sink.set_ctime = self._set_ctime
            try:
                yield aware
            finally:
                freezegun.api.fake_localtime = self._orig_localtime
                file_sink.get_ctime = self._orig_get_ctime
                file_sink.set_ctime = self._orig_set_ctime
