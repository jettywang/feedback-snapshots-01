import functools
import json
import multiprocessing
import os
import pickle
import threading
from contextlib import contextmanager
from threading import Thread

from ._colorizer import Colorizer
from ._locks_machinery import create_handler_lock

try:
    from multiprocessing.reduction import ForkingPickler
except ImportError:  # pragma: no cover
    ForkingPickler = None


def prepare_colored_format(format_, ansi_level):
    colored = Colorizer.prepare_format(format_)
    return colored, colored.colorize(ansi_level)


def prepare_stripped_format(format_):
    colored = Colorizer.prepare_format(format_)
    return colored.strip()


def memoize(function):
    return functools.lru_cache(maxsize=64)(function)


# Records whose "extra" contains a value that could not be transferred to the writer process
# are tagged with this key. It maps to a "NotPicklableValue" describing the serialization error.
NOT_PICKLABLE_KEY = "__loguru_not_picklable__"


class NotPicklableValue:
    """Placeholder substituted for a record value that can not be pickled.

    It is itself picklable so that the sanitized record can still cross the process
    boundary. The original value is never copied: only its type name and a safe string
    representation are retained, together with the reason of the serialization failure.
    """

    __slots__ = ("type_name", "reason", "representation")

    def __init__(self, type_name, reason, representation):
        self.type_name = type_name
        self.reason = reason
        self.representation = representation

    def __repr__(self):
        return "<Not picklable value of type %r: %s (%r)>" % (
            self.type_name,
            self.representation,
            self.reason,
        )

    def __str__(self):
        return self.representation

    def __eq__(self, other):
        return (
            isinstance(other, NotPicklableValue)
            and self.type_name == other.type_name
            and self.reason == other.reason
            and self.representation == other.representation
        )


def _is_picklable(value):
    try:
        if ForkingPickler is None:
            pickle.dumps(value)
        else:
            ForkingPickler.dumps(value)
    except Exception as error:
        return False, error
    return True, None


def _make_not_picklable(value, error):
    try:
        representation = str(value)
    except Exception:
        representation = "<unprintable value>"
    return NotPicklableValue(type(value).__name__, str(error), representation)


def _sanitize_value(value, seen, failures):
    """Return a deep copy of *value* where non-picklable objects are replaced.

    Only reached on the failure path, after the whole record failed to be pickled.
    Each value is probed first and left untouched when it is picklable, so transferable
    fields keep their original identity and contents. Containers are traversed
    recursively so that one bad field does not discard the surrounding values, and
    reference cycles are handled gracefully. Placeholders are appended to *failures*.
    """
    value_id = id(value)
    if value_id in seen:
        return value
    seen.add(value_id)

    if isinstance(value, dict):
        sanitized = {}
        for key, item in value.items():
            if isinstance(key, (str, int, float, bool, tuple)) or key is None:
                sanitized[key] = _sanitize_value(item, seen, failures)
            else:
                placeholder = _make_not_picklable(item, TypeError("non-picklable dictionary key"))
                failures.append(placeholder)
                sanitized[str(key)] = placeholder
        return sanitized
    if isinstance(value, list):
        return [_sanitize_value(item, seen, failures) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_value(item, seen, failures) for item in value)
    if isinstance(value, set):
        sanitized = set()
        for item in value:
            try:
                sanitized.add(_sanitize_value(item, seen, failures))
            except TypeError:
                placeholder = _make_not_picklable(item, TypeError("unhashable value"))
                failures.append(placeholder)
                sanitized.add(placeholder)
        return sanitized

    picklable, error = _is_picklable(value)
    if picklable:
        return value
    placeholder = _make_not_picklable(value, error)
    failures.append(placeholder)
    return placeholder


def _sanitize_record(record):
    """Build a picklable copy of *record*, keeping every transferable field as-is.

    Only values that can not be serialized are replaced by "NotPicklableValue"
    placeholders. The sanitized record is additionally tagged so that the writer
    process (and the sink) can report an independent failure status for this record.
    """
    sanitized_record = record.copy()
    sanitized_extra = {}
    not_picklable_fields = {}

    for key, value in record["extra"].items():
        failures = []
        sanitized_value = _sanitize_value(value, set(), failures)
        if failures:
            not_picklable_fields[key] = failures[0]
        sanitized_extra[key] = sanitized_value

    for key, value in tuple(sanitized_record.items()):
        if key == "extra":
            continue
        sanitized_record[key] = _sanitize_value(value, set(), [])

    sanitized_record["extra"] = sanitized_extra

    if not_picklable_fields:
        sanitized_extra[NOT_PICKLABLE_KEY] = not_picklable_fields

    return sanitized_record, not_picklable_fields


class Message(str):
    __slots__ = ("record",)


class Handler:
    def __init__(
        self,
        *,
        sink,
        name,
        levelno,
        formatter,
        is_formatter_dynamic,
        filter_,
        colorize,
        serialize,
        enqueue,
        multiprocessing_context,
        error_interceptor,
        exception_formatter,
        id_,
        levels_ansi_codes
    ):
        self._name = name
        self._sink = sink
        self._levelno = levelno
        self._formatter = formatter
        self._is_formatter_dynamic = is_formatter_dynamic
        self._filter = filter_
        self._colorize = colorize
        self._serialize = serialize
        self._enqueue = enqueue
        self._multiprocessing_context = multiprocessing_context
        self._error_interceptor = error_interceptor
        self._exception_formatter = exception_formatter
        self._id = id_
        self._levels_ansi_codes = levels_ansi_codes  # Warning, reference shared among handlers

        self._decolorized_format = None
        self._precolorized_formats = {}
        self._memoize_dynamic_format = None

        self._stopped = False
        self._lock = create_handler_lock()
        self._lock_acquired = threading.local()
        self._queue = None
        self._queue_lock = None
        self._confirmation_event = None
        self._confirmation_lock = None
        self._owner_process_pid = None
        self._thread = None

        if self._is_formatter_dynamic:
            if self._colorize:
                self._memoize_dynamic_format = memoize(prepare_colored_format)
            else:
                self._memoize_dynamic_format = memoize(prepare_stripped_format)
        else:
            if self._colorize:
                for level_name in self._levels_ansi_codes:
                    self.update_format(level_name)
            else:
                self._decolorized_format = self._formatter.strip()

        if self._enqueue:
            if self._multiprocessing_context is None:
                self._queue = multiprocessing.SimpleQueue()
                self._confirmation_event = multiprocessing.Event()
                self._confirmation_lock = multiprocessing.Lock()
            else:
                self._queue = self._multiprocessing_context.SimpleQueue()
                self._confirmation_event = self._multiprocessing_context.Event()
                self._confirmation_lock = self._multiprocessing_context.Lock()
            self._queue_lock = create_handler_lock()
            self._owner_process_pid = os.getpid()
            self._thread = Thread(
                target=self._queued_writer, daemon=True, name="loguru-writer-%d" % self._id
            )
            self._thread.start()

    def __repr__(self):
        return "(id=%d, level=%d, sink=%s)" % (self._id, self._levelno, self._name)

    @contextmanager
    def _protected_lock(self):
        """Acquire the lock, but fail fast if its already acquired by the current thread."""
        if getattr(self._lock_acquired, "acquired", False):
            raise RuntimeError(
                "Could not acquire internal lock because it was already in use (deadlock avoided). "
                "This likely happened because the logger was re-used inside a sink, a signal "
                "handler or a '__del__' method. This is not permitted because the logger and its "
                "handlers are not re-entrant."
            )
        try:
            self._lock_acquired.acquired = True
            with self._lock:
                yield
        finally:
            self._lock_acquired.acquired = False

    def emit(self, record, level_id, from_decorator, is_raw, colored_message):
        try:
            if self._levelno > record["level"].no:
                return

            if self._filter is not None:
                if not self._filter(record):
                    return

            if self._is_formatter_dynamic:
                dynamic_format = self._formatter(record)

            formatter_record = record.copy()

            if not record["exception"]:
                formatter_record["exception"] = ""
            else:
                type_, value, tb = record["exception"]
                formatter = self._exception_formatter
                lines = formatter.format_exception(type_, value, tb, from_decorator=from_decorator)
                formatter_record["exception"] = "".join(lines)

            if colored_message is not None and colored_message.stripped != record["message"]:
                colored_message = None

            if is_raw:
                if colored_message is None or not self._colorize:
                    formatted = record["message"]
                else:
                    ansi_level = self._levels_ansi_codes[level_id]
                    formatted = colored_message.colorize(ansi_level)
            elif self._is_formatter_dynamic:
                if not self._colorize:
                    precomputed_format = self._memoize_dynamic_format(dynamic_format)
                    formatted = self._format_record(precomputed_format, formatter_record)
                elif colored_message is None:
                    ansi_level = self._levels_ansi_codes[level_id]
                    _, precomputed_format = self._memoize_dynamic_format(dynamic_format, ansi_level)
                    formatted = self._format_record(precomputed_format, formatter_record)
                else:
                    ansi_level = self._levels_ansi_codes[level_id]
                    formatter, precomputed_format = self._memoize_dynamic_format(
                        dynamic_format, ansi_level
                    )
                    coloring_message = formatter.make_coloring_message(
                        record["message"], ansi_level=ansi_level, colored_message=colored_message
                    )
                    formatter_record["message"] = coloring_message
                    formatted = self._format_record(precomputed_format, formatter_record)

            else:
                if not self._colorize:
                    precomputed_format = self._decolorized_format
                    formatted = self._format_record(precomputed_format, formatter_record)
                elif colored_message is None:
                    ansi_level = self._levels_ansi_codes[level_id]
                    precomputed_format = self._precolorized_formats[level_id]
                    formatted = self._format_record(precomputed_format, formatter_record)
                else:
                    ansi_level = self._levels_ansi_codes[level_id]
                    precomputed_format = self._precolorized_formats[level_id]
                    coloring_message = self._formatter.make_coloring_message(
                        record["message"], ansi_level=ansi_level, colored_message=colored_message
                    )
                    formatter_record["message"] = coloring_message
                    formatted = self._format_record(precomputed_format, formatter_record)

            if self._serialize:
                formatted = self._serialize_record(formatted, record)

            str_record = Message(formatted)
            str_record.record = record

            with self._protected_lock():
                if self._stopped:
                    return
                if self._enqueue:
                    self._enqueue_message(str_record)
                else:
                    self._sink.write(str_record)
        except Exception:
            if not self._error_interceptor.should_catch():
                raise
            self._error_interceptor.print(record)

    def _enqueue_message(self, str_record):
        try:
            self._queue.put(str_record)
            return
        except Exception:
            if not self._error_interceptor.should_catch():
                raise
        # The record could not be transferred to the writer process, most likely
        # because one of its "extra" values is not picklable. Sanitize the record so
        # that every transferable field (including request attribution) is preserved,
        # while only the offending values are replaced by placeholders. The record is
        # then delivered to the sink with an explicit failure status instead of being
        # dropped, and it cannot block or corrupt the surrounding healthy records.
        sanitized_record, _ = _sanitize_record(str_record.record)
        sanitized_message = Message(str_record)
        sanitized_message.record = sanitized_record
        try:
            self._queue.put(sanitized_message)
        except Exception as error:
            self._error_interceptor.print(str_record.record, exception=error)

    def stop(self):
        with self._protected_lock():
            self._stopped = True
            if self._enqueue:
                if self._owner_process_pid != os.getpid():
                    return
                self._queue.put(None)
                self._thread.join()
                if hasattr(self._queue, "close"):
                    self._queue.close()

            try:
                self._sink.stop()
            except Exception:
                if not self._error_interceptor.should_catch():
                    raise
                self._error_interceptor.print(None)

    def complete_queue(self):
        if not self._enqueue:
            return

        with self._confirmation_lock:
            self._queue.put(True)
            self._confirmation_event.wait()
            self._confirmation_event.clear()

    def tasks_to_complete(self):
        if self._enqueue and self._owner_process_pid != os.getpid():
            return []
        lock = self._queue_lock if self._enqueue else self._protected_lock()
        with lock:
            return self._sink.tasks_to_complete()

    def update_format(self, level_id):
        if not self._colorize or self._is_formatter_dynamic:
            return
        ansi_code = self._levels_ansi_codes[level_id]
        self._precolorized_formats[level_id] = self._formatter.colorize(ansi_code)

    @property
    def levelno(self):
        return self._levelno

    @staticmethod
    def _format_record(log_format, record):
        try:
            return log_format.format_map(record)
        except KeyError as e:
            available = ", ".join(map(repr, record.keys()))
            raise ValueError(
                "Failed to format log record: key %s not found.\n"
                "Verify that the format string %r only references valid record keys "
                "and that all required extra keys are present.\n"
                "Available records key are: %s.\n"
                "While using a dynamic formatter as a function, note that it must return "
                "the string to be formatted, not an already formatted message.\n"
                "To include custom data, use 'logger.bind(key=value)' and reference it "
                "as '{extra[key]}' in the format string." % (e, log_format, available)
            ) from e

    @staticmethod
    def _serialize_record(text, record):
        exception = record["exception"]

        if exception is not None:
            exception = {
                "type": None if exception.type is None else exception.type.__name__,
                "value": exception.value,
                "traceback": bool(exception.traceback),
            }

        serializable = {
            "text": text,
            "record": {
                "elapsed": {
                    "repr": record["elapsed"],
                    "seconds": record["elapsed"].total_seconds(),
                },
                "exception": exception,
                "extra": record["extra"],
                "file": {"name": record["file"].name, "path": record["file"].path},
                "function": record["function"],
                "level": {
                    "icon": record["level"].icon,
                    "name": record["level"].name,
                    "no": record["level"].no,
                },
                "line": record["line"],
                "message": record["message"],
                "module": record["module"],
                "name": record["name"],
                "process": {"id": record["process"].id, "name": record["process"].name},
                "template": record["template"],
                "thread": {"id": record["thread"].id, "name": record["thread"].name},
                "time": {"repr": record["time"], "timestamp": record["time"].timestamp()},
            },
        }

        return json.dumps(serializable, default=str, ensure_ascii=False) + "\n"

    def _queued_writer(self):
        message = None
        queue = self._queue

        # We need to use a lock to protect sink during fork.
        # Particularly, writing to stderr may lead to deadlock in child process.
        lock = self._queue_lock

        while True:
            try:
                message = queue.get()
            except Exception:
                with lock:
                    self._error_interceptor.print(None)
                continue

            if message is None:
                break

            if message is True:
                self._confirmation_event.set()
                continue

            with lock:
                try:
                    self._sink.write(message)
                except Exception:
                    self._error_interceptor.print(message.record)

    def __getstate__(self):
        state = self.__dict__.copy()
        state["_lock"] = None
        state["_lock_acquired"] = None
        state["_memoize_dynamic_format"] = None
        if self._enqueue:
            state["_sink"] = None
            state["_thread"] = None
            state["_queue_lock"] = None
        return state

    def __setstate__(self, state):
        self.__dict__.update(state)
        self._lock = create_handler_lock()
        self._lock_acquired = threading.local()
        if self._enqueue:
            self._queue_lock = create_handler_lock()
        if self._is_formatter_dynamic:
            if self._colorize:
                self._memoize_dynamic_format = memoize(prepare_colored_format)
            else:
                self._memoize_dynamic_format = memoize(prepare_stripped_format)
