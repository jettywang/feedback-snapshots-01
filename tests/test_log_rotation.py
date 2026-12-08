#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.
#
"""Regression tests for access/error log rotation handoff.

The USR1 rotation path reopens log files from a Python signal handler that
runs on the worker main thread. In the sync worker that thread is also the
request thread, so the reopen can be dispatched reentrantly while a log
record is inside ``StreamHandler.emit`` (even inside the buffered writer's
flush). The old implementation closed and reopened the same stream inline,
which re-entered the buffered I/O lock (``RuntimeError: reentrant call``),
aborted the generation swap and could drop the in-flight access record or
leave the worker writing to the renamed inode.
"""

import logging
import os
import re
import threading
import time

import pytest

from gunicorn.config import Config
from gunicorn.glogging import Logger


@pytest.fixture
def file_logger(tmp_path):
    access = tmp_path / "access.log"
    error = tmp_path / "error.log"
    cfg = Config()
    cfg.set("accesslog", str(access))
    cfg.set("errorlog", str(error))
    logger = Logger(cfg)
    yield logger, tmp_path, access, error
    for log in (logger.error_log, logger.access_log):
        for handler in list(log.handlers):
            if getattr(handler, "_gunicorn", False):
                log.removeHandler(handler)
                try:
                    handler.close()
                except Exception:
                    pass


def _access_handler(logger):
    handlers = [
        h for h in logger.access_log.handlers
        if isinstance(h, logging.FileHandler)
    ]
    assert len(handlers) == 1
    return handlers[0]


def _wait_stream_closed(stream, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if getattr(stream, "closed", False):
            return True
        time.sleep(0.01)
    return getattr(stream, "closed", False)


class _ReentrantFlushStream:
    """Wraps the handler stream and triggers a rotation from inside flush.

    This deterministically reproduces the signal-handler interleaving that
    occurs when USR1 is dispatched while an emit is flushing its stream on
    the same thread.
    """

    def __init__(self, real_stream, rotate):
        self._real = real_stream
        self._rotate = rotate
        self._triggered = False
        self.closed = False

    def write(self, data):
        return self._real.write(data)

    def flush(self):
        if not self._triggered:
            self._triggered = True
            self._rotate()
        return self._real.flush()

    def close(self):
        self.closed = True
        return self._real.close()

    def fileno(self):
        return self._real.fileno()


def test_double_rotation_keeps_each_generation(file_logger):
    logger, tmp_path, access, error = file_logger
    handler = _access_handler(logger)

    original_stream = handler.stream
    logger.access_log.info("generation-0 line")
    handler.flush()

    archive1 = tmp_path / "access.log.1"
    os.rename(access, archive1)
    logger.reopen_files()
    generation1_stream = handler.stream
    assert generation1_stream is not original_stream

    logger.access_log.info("generation-1 line")
    handler.flush()

    archive2 = tmp_path / "access.log.2"
    os.rename(access, archive2)
    logger.reopen_files()
    generation2_stream = handler.stream
    assert generation2_stream is not generation1_stream

    logger.access_log.info("generation-2 line")
    handler.flush()

    assert archive1.read_text().count("generation-0 line") == 1
    assert archive2.read_text().count("generation-1 line") == 1
    assert access.read_text().count("generation-2 line") == 1

    # Each superseded stream is closed by the retirement closer, releasing
    # the old generation's write handle.
    assert _wait_stream_closed(original_stream)
    assert _wait_stream_closed(generation1_stream)
    assert handler.stream is generation2_stream


def test_reopen_reentrant_during_emit_has_no_logging_error(
        file_logger, capsys):
    logger, tmp_path, access, error = file_logger
    handler = _access_handler(logger)

    # Rotate the path away so the reentrant reopen creates the next file.
    archive = tmp_path / "access.log.1"
    os.rename(access, archive)

    real_stream = handler.stream
    proxy = _ReentrantFlushStream(real_stream, logger.reopen_files)
    handler.stream = proxy

    # The first flush of this record invokes reopen_files() reentrantly,
    # exactly like a USR1 signal delivered inside emit().
    logger.access_log.info("REENTRANT-RECORD-ID")
    handler.flush()

    # Let the retirement closer finish closing the superseded stream.
    assert _wait_stream_closed(proxy)

    captured = capsys.readouterr()
    assert "Logging error" not in captured.err
    assert "reentrant call" not in captured.err
    assert "I/O operation on closed file" not in captured.err

    # The in-flight record was flushed to the generation its writer held.
    assert "REENTRANT-RECORD-ID" in archive.read_text()
    # The rotation still completed: the handler now owns a fresh stream on
    # the new path and can keep logging.
    assert handler.stream is not proxy
    logger.access_log.info("AFTER-REENTRANT-ROTATION")
    handler.flush()
    assert "AFTER-REENTRANT-ROTATION" in access.read_text()


def test_reopen_open_failure_keeps_current_handler(file_logger, monkeypatch):
    logger, tmp_path, access, error = file_logger
    handler = _access_handler(logger)
    current_stream = handler.stream

    def fail_open():
        raise OSError("simulated open failure")

    monkeypatch.setattr(handler, "_open", fail_open)
    # Must not raise into the signal handler / interrupted request.
    logger.reopen_files()

    assert handler.stream is current_stream
    logger.access_log.info("STILL-WRITING")
    handler.flush()
    assert "STILL-WRITING" in access.read_text()


def test_concurrent_writers_during_repeated_rotation(file_logger, capsys):
    logger, tmp_path, access, error = file_logger
    handler = _access_handler(logger)
    stop = threading.Event()
    counter = threading.Lock()
    next_id = 0
    expected_ids = []
    expected_lock = threading.Lock()

    def writer():
        nonlocal next_id
        while not stop.is_set():
            with counter:
                msg_id = next_id
                next_id += 1
            line = "CONCURRENT-ID-%06d" % msg_id
            with expected_lock:
                expected_ids.append(msg_id)
            logger.access_log.info(line)

    threads = [threading.Thread(target=writer, daemon=True)
               for _ in range(6)]
    for thread in threads:
        thread.start()

    generation = 0
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        generation += 1
        archive = tmp_path / ("rot-%03d.log" % generation)
        if access.exists():
            os.rename(access, archive)
        logger.reopen_files()
        time.sleep(0.01)

    stop.set()
    for thread in threads:
        thread.join(timeout=10)
    handler.flush()
    time.sleep(0.3)

    found_counts = {}
    token_re = re.compile(rb"CONCURRENT-ID-(\d{6})")
    for path in tmp_path.glob("*.log"):
        if path.name == "error.log":
            continue
        with open(path, "rb") as handle:
            for match in token_re.finditer(handle.read()):
                rid = int(match.group(1))
                found_counts[rid] = found_counts.get(rid, 0) + 1

    expected_counts = {rid: 1 for rid in expected_ids}
    assert found_counts == expected_counts, (
        "rotation lost or duplicated records: missing=%d duplicate=%d"
        % (len(set(expected_ids) - set(found_counts)),
           sum(1 for count in found_counts.values() if count != 1)))

    captured = capsys.readouterr()
    assert "Logging error" not in captured.err
    assert "reentrant call" not in captured.err
