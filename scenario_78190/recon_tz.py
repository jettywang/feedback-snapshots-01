"""Compressed fall-back timezone for fast, faithful DST overlap probes.

A real DST fall-back repeats one local clock face over an hour.  Here the same
mechanism is compressed to a shift of ``shift_seconds`` (a multiple of the cron
tick period) so the two identical wall faces occur a few tens of seconds apart in
real time while exercising the exact same ``fold``/``utcoffset`` code paths.
"""
from __future__ import annotations

import calendar
from datetime import datetime, timedelta, tzinfo


class CompressedFallBack(tzinfo):
    def __init__(self, transition_epoch: float, old_offset: int, new_offset: int):
        self.transition = transition_epoch
        self.old_offset = old_offset
        self.new_offset = new_offset
        self.shift = old_offset - new_offset
        # Wall label interval that occurs twice: [wall(T)+new, wall(T)+old)
        self.repeated_wall_start = transition_epoch + new_offset
        self.repeated_wall_end = transition_epoch + old_offset

    def _wall_epoch(self, dt: datetime) -> int:
        return calendar.timegm(dt.replace(tzinfo=None).timetuple())

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        if dt is None:
            return None
        wall = self._wall_epoch(dt)
        if self.repeated_wall_start <= wall < self.repeated_wall_end:
            # fold=0 is the first occurrence (old/larger offset), fold=1 the second
            return timedelta(
                seconds=self.new_offset if dt.fold else self.old_offset
            )
        return timedelta(
            seconds=self.old_offset if wall < self.repeated_wall_start
            else self.new_offset
        )

    def dst(self, dt: datetime | None) -> timedelta | None:
        return timedelta(0)

    def tzname(self, dt: datetime | None) -> str:
        return "CFB"

    def __reduce__(self):
        return (CompressedFallBack, (self.transition, self.old_offset, self.new_offset))

    def fromutc(self, dt: datetime) -> datetime:
        # ``dt`` carries the UTC fields with tzinfo=self per the tzinfo contract.
        utc_epoch = calendar.timegm(dt.replace(tzinfo=None).timetuple())
        if utc_epoch < self.transition:
            offset = self.old_offset
            fold = 0
        else:
            offset = self.new_offset
            fold = 0
        wall_epoch = utc_epoch + offset
        if self.repeated_wall_start <= wall_epoch < self.repeated_wall_end:
            # Second pass over the repeated face uses fold=1.
            fold = 1 if offset == self.new_offset else 0
        wall = datetime.utcfromtimestamp(wall_epoch)
        return wall.replace(tzinfo=self, fold=fold)


def repeated_pair(zone: CompressedFallBack, tick_seconds: int) -> tuple[int, int, str]:
    """Return the two UTC epochs and shared wall label of the repeated cron tick."""
    from datetime import UTC
    matches: list[tuple[int, str]] = []
    start = int(zone.transition - zone.shift - tick_seconds * 3)
    end = int(zone.transition + zone.shift + tick_seconds * 3)
    for epoch in range(start, end + 1):
        wall = datetime.fromtimestamp(epoch, UTC).astimezone(zone)
        if wall.second % tick_seconds == 0 and wall.microsecond == 0:
            label = wall.strftime("%Y-%m-%d %H:%M:%S")
            matches.append((epoch, label))
    by_label: dict[str, list[int]] = {}
    for epoch, label in matches:
        by_label.setdefault(label, []).append(epoch)
    for label, epochs in by_label.items():
        if len(epochs) == 2 and epochs[1] - epochs[0] == zone.shift:
            return epochs[0], epochs[1], label
    raise RuntimeError(f"no repeated tick found: {matches}")
