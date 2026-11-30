"""Field-level provenance and export views for patched log records.

Different backend teams wrap :meth:`loguru.Logger.patch` to enrich alerts with
their own ticket numbers.  Several patches may write the *same* field name, and
some of the resulting values must never leave the internal network.

This module keeps, alongside the record, a provenance map describing where each
value of each tracked field came from and which export views are allowed to see
it.  When a field is overwritten, the metadata is re-checked against the patch
that performed the replacement, so the export permission always follows the
final value rather than the field name.

Two independent, read-only views are derived from the same record:

* the "formatter" view (internal sinks and JSON export), and
* the "bridge" view (the standard :mod:`logging` bridge).

A view only filters the data it receives; it never mutates the shared record,
so an operation performed through one view cannot change what the other view
(or the original record) observes.
"""

import copy
import json
import logging
import string

from ._recattrs import RecordException

# Export view identifiers.  A field whose usage list contains one of these may
# be exported through the corresponding sink family.
FORMATTER_VIEW = "formatter"
BRIDGE_VIEW = "bridge"

ALL_VIEWS = (FORMATTER_VIEW, BRIDGE_VIEW)

# Namespace inside the record carrying provenance metadata.  It is stripped from
# every exported view so consumers only see business fields.
PROVENANCE_KEY = "__field_provenance__"


class FieldProvenance:
    """Origin and allowed export usages of a single field value.

    Attributes
    ----------
    source:
        Identifier of the team / patch that produced the value.
    sequence:
        Position of the patch that produced the value, used to verify that
        global and local patches keep their original execution order.
    usages:
        Tuple of export views allowed to disclose the value.
    """

    __slots__ = ("source", "sequence", "usages")

    def __init__(self, source, sequence, usages):
        self.source = source
        self.sequence = sequence
        self.usages = tuple(usages)

    def allows(self, view):
        """Return whether the export ``view`` is permitted for this value."""
        return view in self.usages

    def __repr__(self):
        return "FieldProvenance(source=%r, sequence=%r, usages=%r)" % (
            self.source,
            self.sequence,
            self.usages,
        )


class ProvenanceTracker:
    """Observe patches applied to a record and record per-field provenance.

    A tracker is created for one log emission, seeded with the fields already
    present on the record (for example values coming from ``bind()``), and each
    team patch is run through :meth:`guard` in the exact order Loguru would use.
    The provenance map lives *outside* the record, which keeps the record itself
    a plain dictionary and avoids leaking metadata into user patches.
    """

    def __init__(self, record):
        self._record = record
        self._provenance = {
            key: FieldProvenance("record", -1, ALL_VIEWS) for key in record["extra"]
        }
        self._next_sequence = 0
        self._last_sequence = None

    def guard(self, source, usages, patcher):
        """Run a patcher and re-check every field it creates or overwrites.

        The wrapped record is snapshotted before and after the patcher runs.
        Every key whose value changed (including a brand-new key) gets its
        provenance replaced by this patch's source and allowed usages, so the
        permission follows the final value and its actual origin.

        Parameters
        ----------
        source:
            Identifier of the team owning the patch.
        usages:
            Export views this team is allowed to publish its values to.
        patcher:
            Callable taking the record, as passed to :meth:`Logger.patch`.
        """
        sequence = self._next_sequence
        self._next_sequence += 1
        if self._last_sequence is not None and sequence <= self._last_sequence:
            raise AssertionError("Patchers must run in strictly increasing order")
        self._last_sequence = sequence

        before = dict(self._record["extra"])
        patcher(self._record)
        after = self._record["extra"]

        metadata = FieldProvenance(source, sequence, tuple(usages))
        for key, value in after.items():
            if key not in before or before[key] is not value or before[key] != value:
                self._provenance[key] = metadata

    @property
    def provenance(self):
        """Return the mapping of each tracked field to its provenance."""
        return self._provenance

    def source_of(self, key):
        """Return the source of the field's current value, or ``None``."""
        metadata = self._provenance.get(key)
        return None if metadata is None else metadata.source

    def sequence_of(self, key):
        """Return the patch sequence of the field's current value."""
        metadata = self._provenance.get(key)
        return None if metadata is None else metadata.sequence

    def attach(self):
        """Attach a private, deep-copied snapshot to the record.

        The snapshot travels with the record until the sinks run.  It is stored
        under a reserved key and removed again by every exported view.
        """
        self._record[PROVENANCE_KEY] = {
            key: FieldProvenance(metadata.source, metadata.sequence, metadata.usages)
            for key, metadata in self._provenance.items()
        }
        return self._record

    @staticmethod
    def provenance_of(record):
        """Return the provenance map attached to a record (possibly empty)."""
        return record.get(PROVENANCE_KEY, {})


def tracked_patchers(global_patcher, local_patchers, policies):
    """Pair global and local patchers with their team policies, preserving order.

    The global (``logger.configure(patcher=...)``) patcher always runs first,
    followed by the local ``logger.patch(...)`` chain in its original order.

    Parameters
    ----------
    global_patcher:
        The core-level patcher, or ``None``.
    local_patchers:
        Iterable of callables accumulated by :meth:`Logger.patch`.
    policies:
        Mapping ``patcher -> (source, usages)`` describing each team.  A patcher
        without a policy is treated as an internal-only local contribution.

    Returns
    -------
    list[tuple]
        ``(source, usages, patcher)`` tuples in execution order.
    """
    ordered = []
    if global_patcher is not None:
        source, usages = policies.get(
            global_patcher, ("global-patcher", (FORMATTER_VIEW,))
        )
        ordered.append((source, tuple(usages), global_patcher))
    for patcher in local_patchers:
        source, usages = policies.get(patcher, ("local-patcher", (FORMATTER_VIEW,)))
        ordered.append((source, tuple(usages), patcher))
    return ordered


def _copy_record_value(value):
    if isinstance(value, RecordException):
        return value
    try:
        return copy.deepcopy(value)
    except TypeError:
        return value


def record_view(record, view):
    """Build an independent, read-only projection of ``record`` for ``view``.

    Only fields whose current value's provenance allows ``view`` are retained.
    Fields without provenance (the standard record attributes) are always kept.
    The original record and its provenance map are never modified, and each call
    returns a fresh copy, so projections cannot influence one another.
    """
    provenance = ProvenanceTracker.provenance_of(record)
    projection = {}

    for key, value in record.items():
        if key == PROVENANCE_KEY:
            continue
        if key == "extra":
            projected_extra = {}
            for extra_key, extra_value in value.items():
                metadata = provenance.get(extra_key)
                if metadata is None or metadata.allows(view):
                    projected_extra[extra_key] = _copy_record_value(extra_value)
            projection[key] = projected_extra
        else:
            projection[key] = _copy_record_value(value)

    return projection


def visible_keys(record, view):
    """Return the set of ``extra`` keys visible to ``view`` for the record."""
    provenance = ProvenanceTracker.provenance_of(record)
    return {
        key
        for key in record["extra"]
        if key not in provenance or provenance[key].allows(view)
    }


class _RedactingDict(dict):
    """Mapping returning a redaction marker for missing keys.

    Nested ``extra[key]`` lookups are supported: when a field has been removed
    from a view, the missing key resolves to a marker instead of raising
    :class:`KeyError`, so formatting never leaks the hidden value.
    """

    def __missing__(self, key):
        return "<redacted>"


def _safe_format(log_format, record):
    formatter = string.Formatter()
    mapping = _RedactingDict(record)
    mapping["extra"] = _RedactingDict(record["extra"])
    return formatter.vformat(log_format, (), mapping)


class FormatterViewSink:
    """Render text from the formatter view of each record.

    The sink applies a loguru-style ``{key}`` format string to a projection
    containing only fields the formatter view is allowed to see, then writes the
    rendered line to a stream.  It never reads the bridge view; hidden fields
    render as ``<redacted>`` rather than raising an error.
    """

    def __init__(self, stream, log_format="{message}\n"):
        self._stream = stream
        self._format = log_format

    def write(self, message):
        """Render the formatter view of ``message`` and write it to the stream."""
        projection = record_view(message.record, FORMATTER_VIEW)
        if not projection.get("exception"):
            projection["exception"] = ""
        rendered = _safe_format(self._format, projection)
        self._stream.write(rendered)

    def stop(self):
        """Close the wrapped stream if it exposes a ``close`` method."""
        close = getattr(self._stream, "close", None)
        if callable(close):
            close()

    def tasks_to_complete(self):
        """Return an empty list, the sink has no asynchronous task."""
        return []


class JsonViewSink:
    """Serialize the formatter view of each record as one JSON document.

    The sink receives a loguru ``Message`` and emits a JSON string built from a
    projection that only contains fields the formatter view is allowed to see.
    """

    def __init__(self, stream):
        self._stream = stream

    def write(self, message):
        """Serialize the formatter view of ``message`` as a JSON line."""
        projection = record_view(message.record, FORMATTER_VIEW)
        payload = _json_payload(projection)
        self._stream.write(json.dumps(payload, default=str, ensure_ascii=False) + "\n")

    def stop(self):
        """Close the wrapped stream if it exposes a ``close`` method."""
        close = getattr(self._stream, "close", None)
        if callable(close):
            close()

    def tasks_to_complete(self):
        """Return an empty list, the sink has no asynchronous task."""
        return []


class BridgeViewSink:
    """Forward the bridge view to a standard :mod:`logging` handler.

    A standard :class:`logging.LogRecord` is built from a projection containing
    only fields the bridge view is allowed to see.  Internal-only values are
    therefore absent before the record ever reaches the standard library.
    """

    def __init__(self, handler):
        self._handler = handler

    def write(self, message):
        """Build a standard record from the bridge view and handle it."""
        raw_record = record_view(message.record, BRIDGE_VIEW)
        level = raw_record["level"]
        if level.no < self._handler.level:
            return

        exc = raw_record["exception"]
        record = logging.getLogger().makeRecord(
            raw_record["name"],
            level.no,
            raw_record["file"].path,
            raw_record["line"],
            str(message),
            (),
            (exc.type, exc.value, exc.traceback) if exc else None,
            raw_record["function"],
            {"extra": raw_record["extra"]},
        )

        if exc:
            record.exc_text = "\n"

        record.levelname = level.name
        record.thread = raw_record["thread"].id
        record.threadName = raw_record["thread"].name
        record.process = raw_record["process"].id
        record.processName = raw_record["process"].name

        self._handler.handle(record)

    def stop(self):
        """Close the wrapped standard logging handler."""
        self._handler.close()

    def tasks_to_complete(self):
        """Return an empty list, the sink has no asynchronous task."""
        return []


def _json_payload(record):
    exception = record["exception"]
    if exception is not None:
        exception = {
            "type": None if exception.type is None else exception.type.__name__,
            "value": exception.value,
            "traceback": bool(exception.traceback),
        }

    return {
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
        }
    }


class ProvenancedPatcher:
    """Run an ordered, policy-aware patch chain while recording provenance.

    The patcher is intended to be installed once, either through
    :meth:`Logger.configure` or :meth:`Logger.patch`.  It executes the global
    patcher first and then the local patch chain in their original order, so
    existing override semantics are preserved, and wraps every individual
    patcher with a :class:`ProvenanceTracker.guard` call so each replacement is
    re-checked against the source and allowed usages of the team that made it.

    Parameters
    ----------
    policies:
        Mapping ``patcher -> (source, usages)`` describing each team.  An
        unregistered patcher is treated as an internal-only contribution.
    global_patcher:
        The core-level patcher that would otherwise be configured globally.
    local_patchers:
        The callables that would otherwise be accumulated by
        :meth:`Logger.patch`, in chain order.
    """

    def __init__(self, policies, global_patcher=None, local_patchers=()):
        self._steps = tracked_patchers(global_patcher, local_patchers, policies)

    @property
    def steps(self):
        """Return the ordered ``(source, usages, patcher)`` execution steps."""
        return tuple(self._steps)

    def __call__(self, record):
        """Run every patch in order and attach provenance to ``record``."""
        tracker = ProvenanceTracker(record)
        for source, usages, patcher in self._steps:
            tracker.guard(source, usages, patcher)
        tracker.attach()


def build_patcher(policies, global_patcher=None, local_patchers=()):
    """Build a :class:`ProvenancedPatcher` from raw patchers and team policies."""
    return ProvenancedPatcher(policies, global_patcher, tuple(local_patchers))
