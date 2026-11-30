"""Regenerate the sample security archive used by the attribution investigation.

The archive is produced by Loguru itself: a real file sink with time-based rotation and
gzip compression.  A frozen clock and an injected creation-time table make the rotation
windows and the resulting object names reproducible.

Layout produced under ``<output>/``::

    archive/security.log                               raw tail, 08:10-08:19
    archive/security.2026-11-23_07-50-00_000000.log.gz  normal product, 07:50-08:00
    archive/security-2026-11-23-0800-transfer.log.gz    normal product, 08:00-08:10
    archive/recovered/recovered-phase1.log.gz           truncated, unreadable
"""

import argparse
import builtins
import contextlib
import datetime
import os
import shutil
from unittest import mock

import loguru._file_sink as _file_sink
from freezegun import freeze_time
from loguru import logger

from .archive_probe import LOG_FORMAT, force_utc_clock

UTC = datetime.timezone.utc


class Clock:
    def __init__(self, frozen, start):
        self._frozen = frozen
        self.current = start

    def move(self, target):
        delta = (target - self.current).total_seconds()
        if delta < 0:
            raise ValueError("clock cannot move backwards: %s -> %s" % (self.current, target))
        self._frozen.tick(delta)
        self.current = target

class CtimeTable:
    """Stand-in for the filesystem creation time used by Loguru's rotation naming."""

    def __init__(self):
        self.values = {}

    def get(self, path):
        key = os.path.realpath(path)
        if key not in self.values:
            self.values[key] = datetime.datetime.now().timestamp()
        return self.values[key]

    def set(self, path, timestamp):
        self.values[os.path.realpath(path)] = timestamp


@contextlib.contextmanager
def controlled_filesystem_clock(start):
    force_utc_clock()
    ctimes = CtimeTable()
    real_open = builtins.open

    def patched_open(file, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        path = os.fspath(file)
        existed = os.path.exists(path)
        handle = real_open(file, *args, **kwargs)
        key = os.path.realpath(path)
        if not existed and set("wax") & set(mode) and key not in ctimes.values:
            ctimes.values[key] = datetime.datetime.now().timestamp()
        return handle

    with mock.patch.object(_file_sink, "get_ctime", ctimes.get), mock.patch.object(
        _file_sink, "set_ctime", ctimes.set
    ), mock.patch.object(builtins, "open", patched_open), freeze_time(
        start.replace(microsecond=0).isoformat()
    ) as frozen:
        yield Clock(frozen, start)


def _at(hour, minute, second=0):
    return datetime.datetime(2026, 11, 23, hour, minute, second, tzinfo=UTC)


def _emit(clock, at, event, message):
    clock.move(at)
    logger.bind(event=event).info(message)


def build_recovered_source(work_directory):
    """An earlier 07:40 window, produced in isolation and kept only as the damaged subject."""
    start = _at(7, 40)
    with controlled_filesystem_clock(start) as clock:
        sink = logger.add(
            os.path.join(work_directory, "security.log"),
            format=LOG_FORMAT,
            rotation=datetime.timedelta(minutes=10),
            compression="gz",
            catch=False,
        )
        _emit(clock, _at(7, 40), "SEC-1720", "rotation baseline")
        _emit(clock, _at(7, 43), "SEC-1721", "sweep")
        _emit(clock, _at(7, 47), "SEC-1722", "checkpoint")
        _emit(clock, _at(7, 50), "SEC-1730", "rotation trigger")
        logger.remove(sink)
    return os.path.join(work_directory, "security.2026-11-23_07-40-00_000000.log.gz")


def build_main_session(archive_directory):
    """The retained archive: one raw tail and two normal compressed products."""
    start = _at(7, 50)
    with controlled_filesystem_clock(start) as clock:
        sink = logger.add(
            os.path.join(archive_directory, "security.log"),
            format=LOG_FORMAT,
            rotation=datetime.timedelta(minutes=10),
            compression="gz",
            catch=False,
        )
        _emit(clock, _at(7, 50), "SEC-1000", "cycle open")
        _emit(clock, _at(7, 58), "SEC-47311", "policy revision r11")
        _emit(clock, _at(7, 59), "SEC-4730", "note: SEC-4731 deferred to next window")
        _emit(clock, _at(8, 0), "SEC-2000", "handover; rotation boundary")
        _emit(clock, _at(8, 7), "SEC-4731", "quarantine applied to endpoint-42")
        _emit(clock, _at(8, 9, 30), "SEC-2002", "heartbeat")
        _emit(clock, _at(8, 10), "SEC-3000", "audit open; rotation boundary")
        _emit(clock, _at(8, 15), "SEC-4732", "post-check of SEC-4731")
        _emit(clock, _at(8, 19), "SEC-3001", "close")
        logger.remove(sink)


def _truncate(source, destination, keep):
    with open(source, "rb") as file:
        data = file.read(keep)
    with open(destination, "wb") as file:
        file.write(data)


def build_archive(output):
    archive_directory = os.path.join(output, "archive")
    work_directory = os.path.join(output, "work")
    if os.path.exists(work_directory):
        shutil.rmtree(work_directory)
    os.makedirs(output, exist_ok=True)
    os.makedirs(work_directory)
    if os.path.exists(archive_directory):
        for name in os.listdir(archive_directory):
            path = os.path.join(archive_directory, name)
            if os.path.isdir(path):
                shutil.rmtree(path)
            elif name != ".gitignore":
                os.remove(path)
    else:
        os.makedirs(archive_directory)

    recovered_source = build_recovered_source(work_directory)
    build_main_session(archive_directory)

    recovered_directory = os.path.join(archive_directory, "recovered")
    os.makedirs(recovered_directory)
    _truncate(recovered_source, os.path.join(recovered_directory, "recovered-phase1.log.gz"), 60)

    os.replace(
        os.path.join(archive_directory, "security.2026-11-23_08-00-00_000000.log.gz"),
        os.path.join(archive_directory, "security-2026-11-23-0800-transfer.log.gz"),
    )

    shutil.rmtree(work_directory)
    return archive_directory


def main(argv=None):
    default = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=default)
    arguments = parser.parse_args(argv)
    print(build_archive(arguments.output))


if __name__ == "__main__":
    main()
