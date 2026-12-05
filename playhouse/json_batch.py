"""Batchable, evidence-preserving JSON update chain for Peewee + SQLite.

The maintenance pattern this module replaces walks business JSON records one
row (and one leaf) at a time: a ``SELECT`` to locate the value followed by a
full-document ``UPDATE`` per leaf.  It is expensive, and when path identity is
flattened into dot-joined strings a complete object key that itself contains a
dot (``"a.b"``) is reported and addressed exactly like the nested path
``a -> b``; evidence for two different targets merges into one path.

``JsonBatchRunner`` keeps two things separate:

* the **original path identity** supplied by the caller (typed segments plus the
  original spec string), which is the evidence key; and
* the **compiled SQLite JSONPath** (dot-quoted labels with JSON-style escaping
  and ``[n]`` / ``[#-n]`` indexes), which is bound as a parameter and passed to
  SQLite's JSON interfaces.

All mutations targeting one row are folded into a single chained
``json_set`` / ``json_replace`` / ``json_remove`` ``UPDATE``.  Every planned
operation produces a :class:`ChangeRecord` naming the target object (table and
primary-key value), the original path, the unambiguous compiled path, the old
and new value state (``value`` / ``json_null`` / ``absent``) and the write
outcome.

Conditional writes carry path-aware guards inside the ``WHERE`` clause
(``json_type`` + ``json_extract``), so when a concurrent change invalidates a
condition the statement matches zero rows and the batch reports
``condition_failed`` instead of overwriting.  Transactions stay under the
caller's control (``db.atomic()`` or explicit ``BEGIN`` / ``ROLLBACK``); this
module only issues the statements.

Only SQLite JSON functions are used.  Tested against SQLite 3.50/3.51.
"""

from __future__ import annotations

import dataclasses
import json as _json
import re
from collections.abc import Sequence
from typing import Any, Callable, Optional

__all__ = [
    "AppendIndex",
    "BatchConditionError",
    "BatchReport",
    "ChangeRecord",
    "Expect",
    "Index",
    "JsonBatch",
    "JsonOp",
    "JsonPath",
    "JsonBatchRunner",
    "Key",
    "MISSING",
    "NO_GUARD",
    "NO_VALUE",
    "JSON_NULL",
    "StatementRecord",
    "WritePolicy",
    "quote_identifier",
    "set_op",
    "remove_op",
]


# ---------------------------------------------------------------------------
# State sentinels
# ---------------------------------------------------------------------------

class _Sentinel:
    __slots__ = ("name",)

    def __init__(self, name: str):
        self.name = name

    def __repr__(self) -> str:
        return "<%s>" % self.name

    def __bool__(self) -> bool:
        return False


#: Marks an explicit JSON ``null`` leaf (distinct from a missing path).
JSON_NULL = _Sentinel("JSON_NULL")
#: Marks a path that does not exist in the document.
MISSING = _Sentinel("MISSING")
#: No optimistic condition attached to an operation.
NO_GUARD = _Sentinel("NO_GUARD")
#: No value supplied for a set/replace operation.
NO_VALUE = _Sentinel("NO_VALUE")


# ---------------------------------------------------------------------------
# Path model
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Key:
    """A literal object-key segment.  ``name`` may contain dots/quotes."""

    name: str


@dataclasses.dataclass(frozen=True)
class Index:
    """A zero-based array index.  Negative indexes compile to SQLite's
    ``[#-n]`` form (plain ``[-1]`` is rejected by SQLite JSON paths)."""

    index: int


@dataclasses.dataclass(frozen=True)
class AppendIndex:
    """The SQLite ``[#]`` marker: append to the end of an array."""


@dataclasses.dataclass(frozen=True)
class PathLookup:
    state: str  # "value" | "json_null" | "absent" | "blocked"
    value: Any = None
    exists: bool = False


_BARE_LABEL_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*$")


class JsonPath:
    """An ordered, typed JSON path with a preserved original specification.

    Construct via :meth:`parse` or directly from segments::

        JsonPath([Key("doc"), Key("a.b")])   # literal key "a.b"
        JsonPath([Key("doc"), Key("a"), Key("b")])  # nested doc.a.b

    The two objects have different :meth:`identity` and different
    :meth:`compile_sqlite` output even though a naive dot join renders both as
    ``doc.a.b``.
    """

    def __init__(self, segments: Sequence[Any], original: Optional[str] = None):
        self.segments: tuple = tuple(segments)
        self.original = original

    # -- construction -------------------------------------------------------

    @classmethod
    def parse(cls, spec: Any) -> "JsonPath":
        if isinstance(spec, JsonPath):
            return spec
        if isinstance(spec, (Key, Index, AppendIndex)):
            return cls((spec,), original=type(spec).__name__)
        if isinstance(spec, bool):
            raise TypeError("path spec must be a string, segment or sequence")
        if isinstance(spec, int):
            return cls((Index(spec),), original=str(spec))
        if isinstance(spec, str):
            return cls._parse_dsl(spec)
        if isinstance(spec, Sequence) and not isinstance(spec, (bytes, bytearray)):
            segments = []
            for part in spec:
                if isinstance(part, (Key, Index, AppendIndex)):
                    segments.append(part)
                elif isinstance(part, bool):
                    raise TypeError("boolean is not a valid path segment")
                elif isinstance(part, int):
                    segments.append(Index(part))
                elif isinstance(part, str):
                    # Structured input: every string is ONE literal key, so
                    # ["a.b"] addresses the complete key "a.b", never a->b.
                    segments.append(Key(part))
                else:
                    raise TypeError("unsupported path segment: %r" % (part,))
            if not segments:
                raise ValueError("path must contain at least one segment")
            return cls(tuple(segments), original=repr(list(spec)))
        raise TypeError("unsupported path spec: %r" % (spec,))

    @staticmethod
    def _read_quoted(text: str, pos: int) -> tuple[str, int]:
        """Read a double-quoted JSON-ish label starting at ``text[pos]``."""
        n = len(text)
        start = pos
        pos += 1  # opening quote
        chars = ['"']
        while pos < n:
            ch = text[pos]
            if ch == "\\" and pos + 1 < n:
                chars.append(text[pos:pos + 2])
                pos += 2
                continue
            if ch == '"':
                chars.append('"')
                return _decode_quoted("".join(chars)), pos + 1
            chars.append(ch)
            pos += 1
        raise ValueError("unterminated quoted path label in %r" % text[start:])

    @classmethod
    def _parse_dsl(cls, text: str) -> "JsonPath":
        raw = text.strip()
        if not raw:
            raise ValueError("empty path specification")
        if raw[0] == "$":
            raw = raw[1:]
        segments: list = []
        i, n = 0, len(raw)
        while i < n:
            ch = raw[i]
            if ch == ".":
                i += 1
                if i < n and raw[i] == '"':
                    value, i = cls._read_quoted(raw, i)
                    segments.append(Key(value))
                    continue
                j = i
                while j < n and raw[j] not in ".[":
                    j += 1
                label = raw[i:j]
                if not label:
                    raise ValueError("empty key label in path %r" % text)
                segments.append(Key(label))
                i = j
            elif ch == "[":
                i += 1
                if i < n and raw[i] == '"':
                    value, i = cls._read_quoted(raw, i)
                    if i < n and raw[i] == "]":
                        i += 1
                    segments.append(Key(value))
                    continue
                end = raw.find("]", i)
                if end == -1:
                    raise ValueError("unterminated array index in path %r" % text)
                token = raw[i:end].strip()
                i = end + 1
                if token == "#":
                    segments.append(AppendIndex())
                elif token.startswith("#-") and token[2:].isdigit():
                    segments.append(Index(-int(token[2:])))
                elif token.lstrip("-").isdigit():
                    segments.append(Index(int(token)))
                else:
                    segments.append(Key(token))
            else:
                j = i
                while j < n and raw[j] not in ".[":
                    j += 1
                label = raw[i:j]
                if not label:
                    raise ValueError("cannot parse path %r at position %d" % (text, i))
                segments.append(Key(label))
                i = j
        if not segments:
            raise ValueError("path %r has no segments" % text)
        return cls(tuple(segments), original=text)

    # -- rendering / identity ----------------------------------------------

    def compile_sqlite(self) -> str:
        """Compile to the SQLite JSONPath text (pass it as a bound param).

        Object labels use ``."<escaped>"`` with JSON-style escaping, which is
        the encoding exercised by Peewee's own SQLite JSON helper and verified
        on SQLite 3.50/3.51.  Negative indexes use ``[#-n]`` because plain
        ``[-n]`` is rejected by the SQLite JSON path parser.
        """
        out = ["$"]
        for seg in self.segments:
            if isinstance(seg, Key):
                escaped = seg.name.replace("\\", "\\\\").replace('"', '\\"')
                out.append('."%s"' % escaped)
            elif isinstance(seg, Index):
                if seg.index < 0:
                    out.append("[#%d]" % seg.index)
                else:
                    out.append("[%d]" % seg.index)
            elif isinstance(seg, AppendIndex):
                out.append("[#]")
            else:  # pragma: no cover - defensive
                raise TypeError("unknown path segment %r" % seg)
        return "".join(out)

    def identity(self) -> tuple:
        """Hashable exact-path identity; dot keys and nested chains differ."""
        return tuple(
            ("k", seg.name) if isinstance(seg, Key)
            else ("i", seg.index) if isinstance(seg, Index)
            else ("a",)
            for seg in self.segments
        )

    def display(self) -> str:
        """Human-readable canonical DSL (familiar ``a.b`` / ``["a.b"]``)."""
        out = ["$"]
        for seg in self.segments:
            if isinstance(seg, Key):
                if _BARE_LABEL_RE.match(seg.name) and not seg.name[0].isdigit():
                    out.append("." + seg.name)
                else:
                    out.append("[" + _json.dumps(seg.name, ensure_ascii=False) + "]")
            elif isinstance(seg, Index):
                out.append("[%d]" % seg.index)
            else:
                out.append("[#]")
        return "".join(out)

    def kind(self) -> str:
        has_key = any(isinstance(s, Key) for s in self.segments)
        has_index = any(isinstance(s, (Index, AppendIndex)) for s in self.segments)
        dotted = any(isinstance(s, Key) and "." in s.name for s in self.segments)
        if dotted and has_index:
            return "dotted_key_with_array"
        if dotted:
            return "literal_dotted_key"
        if has_key and has_index:
            return "mixed_nested_array"
        if has_index:
            return "array_index"
        if len(self.segments) > 1:
            return "nested_keys"
        return "single_key"

    # -- python-side resolution (evidence / planning) -----------------------

    def lookup(self, doc: Any) -> PathLookup:
        current = doc
        for seg in self.segments:
            if isinstance(seg, Key):
                if isinstance(current, dict) and seg.name in current:
                    current = current[seg.name]
                elif isinstance(current, dict):
                    return PathLookup("absent", None, False)
                else:
                    return PathLookup("blocked", None, False)
            elif isinstance(seg, Index):
                if not isinstance(current, list):
                    return PathLookup("blocked", None, False)
                idx = seg.index
                if idx < 0:
                    idx += len(current)
                if not 0 <= idx < len(current):
                    return PathLookup("absent", None, False)
                current = current[idx]
            else:  # AppendIndex has no current value
                return PathLookup("absent", None, False)
        if current is None:
            return PathLookup("json_null", None, True)
        return PathLookup("value", current, True)

    def __repr__(self) -> str:
        return "JsonPath(%s, original=%r)" % (self.compile_sqlite(), self.original)


def _decode_quoted(token: str) -> str:
    try:
        decoded = _json.loads(token)
        if isinstance(decoded, str):
            return decoded
    except (ValueError, TypeError):
        pass
    # SQL-style doubled quotes as a fallback.
    return token[1:-1].replace('""', '"')


# ---------------------------------------------------------------------------
# Expectations / policy / records
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Expect:
    """Path-aware optimistic condition.

    ``state`` is one of ``value`` (compare by JSON type and value),
    ``null`` (explicit JSON null), ``absent`` (path missing) or ``exists``
    (path present, including JSON null).
    """

    state: str
    value: Any = None

    @staticmethod
    def coerce(expect: Any) -> Optional["Expect"]:
        if expect is NO_GUARD:
            return None
        if isinstance(expect, Expect):
            return expect
        if expect is JSON_NULL or expect is None:
            # An explicit ``expect=None`` guards on an explicit JSON null.
            return Expect("null")
        if expect is MISSING:
            return Expect("absent")
        return Expect("value", expect)

    def description(self) -> str:
        if self.state == "value":
            return "= %r (%s)" % (self.value, type(self.value).__name__)
        return self.state


@dataclasses.dataclass
class WritePolicy:
    #: "report" collects condition failures and keeps processing rows;
    #: "raise" raises BatchConditionError after the first failed row group
    #: (use together with db.atomic() to roll the whole batch back).
    on_condition_failure: str = "report"
    #: Drop writes whose target already equals the intended value so those
    #: leaves never enter the UPDATE chain or the SQL count.
    prune_unchanged: bool = True

    def __post_init__(self):
        if self.on_condition_failure not in ("report", "raise"):
            raise ValueError(
                "on_condition_failure must be 'report' or 'raise', got %r"
                % self.on_condition_failure)


STATUS_PLANNED = "planned"
STATUS_APPLIED = "applied"
STATUS_SKIPPED_UNCHANGED = "skipped_unchanged"
STATUS_SKIPPED_ALREADY_ABSENT = "skipped_already_absent"
STATUS_SKIPPED_REPLACE_ABSENT = "skipped_replace_absent"
STATUS_CONDITION_FAILED = "condition_failed"
STATUS_ROW_BLOCKED = "row_blocked"
STATUS_TARGET_MISSING = "target_missing"


@dataclasses.dataclass
class JsonOp:
    """One intended leaf mutation.  ``row_id`` is the target table PK."""

    row_id: Any
    path: Any
    operation: str = "set"  # set | replace | remove
    value: Any = NO_VALUE
    expect: Any = NO_GUARD
    ref: Any = None
    label: Optional[str] = None

    def __post_init__(self):
        if self.operation not in ("set", "replace", "remove"):
            raise ValueError("operation must be set/replace/remove, got %r"
                             % self.operation)
        if self.operation in ("set", "replace") and self.value is NO_VALUE:
            raise ValueError("%s op requires a value (use None/JSON_NULL for "
                             "an explicit JSON null)" % self.operation)
        self.path_obj = JsonPath.parse(self.path)


def set_op(row_id: Any, path: Any, value: Any, expect: Any = NO_GUARD,
           ref: Any = None, label: Optional[str] = None) -> JsonOp:
    return JsonOp(row_id, path, "set", value, expect, ref, label)


def replace_op(row_id: Any, path: Any, value: Any, expect: Any = NO_GUARD,
               ref: Any = None, label: Optional[str] = None) -> JsonOp:
    return JsonOp(row_id, path, "replace", value, expect, ref, label)


def remove_op(row_id: Any, path: Any, expect: Any = NO_GUARD,
              ref: Any = None, label: Optional[str] = None) -> JsonOp:
    return JsonOp(row_id, path, "remove", NO_VALUE, expect, ref, label)


class JsonBatch:
    """Fluent collector for a batch of :class:`JsonOp`."""

    def __init__(self, ops: Optional[Sequence[JsonOp]] = None):
        self.ops: list[JsonOp] = list(ops or ())

    def add(self, op: JsonOp) -> "JsonBatch":
        self.ops.append(op)
        return self

    def set(self, row_id: Any, path: Any, value: Any,
            expect: Any = NO_GUARD, ref: Any = None,
            label: Optional[str] = None) -> "JsonBatch":
        return self.add(set_op(row_id, path, value, expect, ref, label))

    def replace(self, row_id: Any, path: Any, value: Any,
                expect: Any = NO_GUARD, ref: Any = None,
                label: Optional[str] = None) -> "JsonBatch":
        return self.add(replace_op(row_id, path, value, expect, ref, label))

    def remove(self, row_id: Any, path: Any,
               expect: Any = NO_GUARD, ref: Any = None,
               label: Optional[str] = None) -> "JsonBatch":
        return self.add(remove_op(row_id, path, expect, ref, label))

    def __len__(self) -> int:
        return len(self.ops)


@dataclasses.dataclass
class StatementRecord:
    seq: int
    kind: str  # plan_select | row_update | recheck_select
    sql: str
    params: list
    rowcount: Optional[int] = None

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ChangeRecord:
    seq: int
    table: str
    pk_column: str
    row_id: Any
    field: str
    operation: str
    original_path: str
    segments: list
    path_identity: list
    sqlite_path: str
    canonical_path: str
    path_kind: str
    old_state: str
    old_value: Any
    intended_state: str
    intended_value: Any
    shifts_array: bool = False
    expect_desc: Optional[str] = None
    ref: Any = None
    label: Optional[str] = None
    status: str = STATUS_PLANNED
    matched_rows: Optional[int] = None
    actual_state: Optional[str] = None
    actual_value: Any = None
    reason: Optional[str] = None
    statement_seq: Optional[int] = None

    def to_dict(self) -> dict:
        data = dataclasses.asdict(self)
        return data


@dataclasses.dataclass
class BatchReport:
    records: list[ChangeRecord]
    statements: list[StatementRecord]
    policy: dict

    @property
    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for record in self.records:
            out[record.status] = out.get(record.status, 0) + 1
        return out

    @property
    def applied(self) -> list[ChangeRecord]:
        return [r for r in self.records if r.status == STATUS_APPLIED]

    @property
    def skipped(self) -> list[ChangeRecord]:
        return [r for r in self.records if r.status.startswith("skipped")]

    @property
    def failures(self) -> list[ChangeRecord]:
        return [r for r in self.records
                if r.status in (STATUS_CONDITION_FAILED, STATUS_ROW_BLOCKED,
                                STATUS_TARGET_MISSING)]

    @property
    def sql_count(self) -> int:
        return len(self.statements)

    @property
    def statement_counts(self) -> dict[str, int]:
        return _count_kinds(self.statements)

    def records_by_exact_path(self) -> dict[tuple, list[ChangeRecord]]:
        """Index evidence by ``(table, row_id, path_identity)``.

        A literal dotted key and a nested chain produce different keys even
        when their dot-joined strings look alike.
        """
        index: dict[tuple, list[ChangeRecord]] = {}
        for record in self.records:
            key = (record.table, _json.dumps(record.row_id, default=str),
                   tuple(tuple(seg) for seg in record.path_identity))
            index.setdefault(key, []).append(record)
        return index

    def to_dict(self) -> dict:
        return {
            "policy": self.policy,
            "sql_count": self.sql_count,
            "statement_counts": _count_kinds(self.statements),
            "counts": self.counts,
            "statements": [s.to_dict() for s in self.statements],
            "changes": [r.to_dict() for r in self.records],
        }

    def to_json(self, indent: int = 2) -> str:
        return _json.dumps(self.to_dict(), indent=indent, ensure_ascii=False,
                           default=str)

    def markdown(self) -> str:
        lines = [
            "| # | target | original path | compiled SQLite path | op | "
            "old state | intended | status | detail |",
            "|---|--------|---------------|----------------------|----|"
            "-----------|----------|--------|--------|",
        ]
        for r in self.records:
            target = "%s.%s=%s" % (r.table, r.pk_column, r.row_id)
            intended = ("<json null>" if r.intended_state == "json_null"
                         else _short(r.intended_value))
            old = r.old_state if r.old_state != "value" else _short(r.old_value)
            detail = r.reason or (
                ("actual=%s:%s" % (r.actual_state, _short(r.actual_value)))
                if r.actual_state else "")
            lines.append("| %d | `%s` | `%s` | `%s` | %s | %s | %s | %s | %s |"
                        % (r.seq, target, r.original_path, r.sqlite_path,
                           r.operation, old, intended, r.status,
                           detail.replace("|", "\\|")))
        return "\n".join(lines)


class BatchConditionError(RuntimeError):
    """Raised when ``on_condition_failure='raise'`` and a guard does not hold."""

    def __init__(self, report: BatchReport, failures: list[ChangeRecord]):
        self.report = report
        self.failures = failures
        paths = ", ".join("%s@%s" % (r.row_id, r.original_path)
                          for r in failures)
        super().__init__("batch condition failed for: %s" % paths)


# ---------------------------------------------------------------------------
# SQL helpers
# ---------------------------------------------------------------------------

def quote_identifier(name: str) -> str:
    """Quote a SQL identifier (table/column) for SQLite."""
    return '"' + str(name).replace('"', '""') + '"'


def _count_kinds(statements: Sequence[StatementRecord]) -> dict[str, int]:
    out: dict[str, int] = {}
    for stmt in statements:
        out[stmt.kind] = out.get(stmt.kind, 0) + 1
    return out


def _short(value: Any, limit: int = 48) -> str:
    text = value if isinstance(value, str) else _json.dumps(
        value, ensure_ascii=False, default=str)
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    return text.replace("\n", "\\n")


def _same_json_value(old: Any, new: Any) -> bool:
    """Type-sensitive JSON equality (1 != 1.0, True != 1)."""
    if isinstance(old, bool) or isinstance(new, bool):
        return isinstance(old, bool) and isinstance(new, bool) and old == new
    if isinstance(old, (int, float)) and isinstance(new, (int, float)):
        return type(old) is type(new) and old == new
    return old == new


def _guard_sql(column_q: str, path_sql: str, expect: Optional[Expect]) -> tuple[str, list]:
    if expect is None:
        return "", []
    p = path_sql
    if expect.state == "absent":
        return "json_type(%s, ?) IS NULL" % column_q, [p]
    if expect.state == "exists":
        return "json_type(%s, ?) IS NOT NULL" % column_q, [p]
    if expect.state == "null":
        return "json_type(%s, ?) = 'null'" % column_q, [p]
    value = expect.value
    if isinstance(value, bool):
        return "json_type(%s, ?) = ?" % column_q, [p, "true" if value else "false"]
    if isinstance(value, int):
        return ("json_type(%s, ?) = 'integer' AND json_extract(%s, ?) = ?"
                % (column_q, column_q)), [p, p, int(value)]
    if isinstance(value, float):
        return ("json_type(%s, ?) = 'real' AND json_extract(%s, ?) = ?"
                % (column_q, column_q)), [p, p, float(value)]
    if isinstance(value, str):
        return ("json_type(%s, ?) = 'text' AND json_extract(%s, ?) = ?"
                % (column_q, column_q)), [p, p, value]
    if isinstance(value, (dict, list)):
        canonical = _json.dumps(value, separators=(",", ":"),
                                ensure_ascii=False)
        return ("json_type(%s, ?) IN ('object','array') AND "
                "json_extract(%s, ?) = ?" % (column_q, column_q)), \
               [p, p, canonical]
    raise TypeError("unsupported expect value: %r" % (value,))


def _expect_matches(expect: Any, lookup: PathLookup) -> bool:
    exp = Expect.coerce(expect)
    if exp is None:
        return True
    if exp.state == "absent":
        return lookup.state in ("absent", "blocked")
    if exp.state == "exists":
        return lookup.state in ("value", "json_null")
    if exp.state == "null":
        return lookup.state == "json_null"
    value = exp.value
    if isinstance(value, bool):
        return lookup.state == "value" and isinstance(lookup.value, bool) \
            and lookup.value is value
    if isinstance(value, int):
        return lookup.state == "value" and type(lookup.value) is int \
            and lookup.value == value
    if isinstance(value, float):
        return lookup.state == "value" and type(lookup.value) is float \
            and lookup.value == value
    if isinstance(value, str):
        return lookup.state == "value" and isinstance(lookup.value, str) \
            and lookup.value == value
    if isinstance(value, (dict, list)):
        return lookup.state == "value" and _same_json_value(lookup.value, value)
    return False


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class _RowGroup:
    row_id: Any
    indices: list[int]


@dataclasses.dataclass
class PlannedBatch:
    records: list[ChangeRecord]
    groups: list[_RowGroup]
    statements: list[StatementRecord]
    policy: WritePolicy


class JsonBatchRunner:
    """Plan and execute chained JSON updates through a Peewee database.

    Parameters
    ----------
    db:
        A Peewee ``Database`` (typically ``SqliteDatabase``).  Statements are
        issued with :meth:`peewee.Database.execute_sql`; transaction control
        stays with the caller.
    table, column, pk:
        Target table name, JSON TEXT column name and primary-key column name.
    json_dumps / json_loads:
        Optional codecs (defaults to :mod:`json`).
    on_statement:
        Optional callback ``fn(StatementRecord)`` invoked for every SQL
        statement the runner issues.
    """

    def __init__(self, db: Any, table: str, column: str, pk: str = "id",
                 model: Any = None, json_dumps: Optional[Callable] = None,
                 json_loads: Optional[Callable] = None,
                 on_statement: Optional[Callable[[StatementRecord], None]] = None):
        self.db = db
        self.table = table
        self.column = column
        self.pk = pk
        self.model = model
        self.dumps = json_dumps or _json.dumps
        self.loads = json_loads or _json.loads
        self.on_statement = on_statement

    @classmethod
    def for_model(cls, model: Any, column: Any, pk: Optional[str] = None,
                  db: Any = None, **kwargs: Any) -> "JsonBatchRunner":
        """Bind to a Peewee model.  ``column`` is a field instance, field
        attribute name or column name."""
        meta = model._meta
        database = db or getattr(meta, "database", None)
        if database is None:
            raise ValueError("model has no bound database; pass db= explicitly")
        if isinstance(column, str):
            field_obj = meta.fields.get(column)
            if field_obj is None:
                for candidate in meta.sorted_fields:
                    if candidate.column_name == column:
                        field_obj = candidate
                        break
            column_name = field_obj.column_name if field_obj is not None else column
        else:
            column_name = column.column_name
        if pk is None:
            pk_field = getattr(meta, "primary_key", None)
            pk = pk_field.column_name if hasattr(pk_field, "column_name") else "id"
        return cls(database, meta.table_name, column_name, pk, model=model,
                   **kwargs)

    # -- statement execution ------------------------------------------------

    def _execute(self, sql: str, params: Sequence[Any], kind: str,
                  log: list[StatementRecord]) -> tuple[Any, StatementRecord]:
        cursor = self.db.execute_sql(sql, tuple(params))
        record = StatementRecord(
            seq=len(log) + 1, kind=kind, sql=sql,
            params=list(params), rowcount=getattr(cursor, "rowcount", None))
        log.append(record)
        if self.on_statement is not None:
            self.on_statement(record)
        return cursor, record

    # -- planning ------------------------------------------------------------

    def plan(self, ops: Sequence[JsonOp],
             policy: Optional[WritePolicy] = None) -> PlannedBatch:
        policy = policy or WritePolicy()
        ops = list(ops)
        if not ops:
            return PlannedBatch([], [], [], policy)

        q_table = quote_identifier(self.table)
        q_column = quote_identifier(self.column)
        q_pk = quote_identifier(self.pk)

        row_ids: list = []
        for op in ops:
            if op.row_id is None:
                raise ValueError("every JsonOp needs a row_id (target PK)")
            if op.row_id not in row_ids:
                row_ids.append(op.row_id)

        documents: dict[Any, Any] = {}
        statements: list[StatementRecord] = []
        for chunk in _chunks(row_ids, 400):
            placeholders = ",".join("?" for _ in chunk)
            sql = ("SELECT %s, %s FROM %s WHERE %s IN (%s)"
                   % (q_pk, q_column, q_table, q_pk, placeholders))
            cursor, _ = self._execute(sql, chunk, "plan_select", statements)
            for row_id, raw in cursor.fetchall():
                if isinstance(raw, str):
                    try:
                        documents[row_id] = self.loads(raw)
                    except (TypeError, ValueError):
                        documents[row_id] = raw
                else:
                    documents[row_id] = raw

        records: list[ChangeRecord] = []
        group_map: dict[Any, list[int]] = {}
        group_order: list[Any] = []

        for seq, op in enumerate(ops, start=1):
            path: JsonPath = op.path_obj
            row_exists = op.row_id in documents
            doc = documents.get(op.row_id)
            lookup = path.lookup(doc) if row_exists else PathLookup(
                "absent", None, False)

            if op.operation == "remove":
                intended_state = "absent"
                intended_value = None
            else:
                if op.value is None or op.value is JSON_NULL:
                    intended_state = "json_null"
                    intended_value = None
                else:
                    intended_state = "value"
                    intended_value = op.value

            expect = Expect.coerce(op.expect)
            record = ChangeRecord(
                seq=seq, table=self.table, pk_column=self.pk,
                row_id=op.row_id, field=self.column,
                operation=op.operation,
                original_path=path.original if path.original is not None
                else path.display(),
                segments=[_segment_dict(s) for s in path.segments],
                path_identity=list(path.identity()),
                sqlite_path=path.compile_sqlite(),
                canonical_path=path.display(),
                path_kind=path.kind(),
                shifts_array=(op.operation == "remove"
                             and bool(path.segments)
                             and isinstance(path.segments[-1], Index)),
                old_state=lookup.state,
                old_value=lookup.value if lookup.state in ("value", "json_null")
                else None,
                intended_state=intended_state,
                intended_value=intended_value,
                expect_desc=expect.description() if expect else None,
                ref=op.ref, label=op.label,
            )
            record.path_obj = path  # type: ignore[attr-defined]
            record.expect_obj = expect  # type: ignore[attr-defined]

            status = STATUS_PLANNED
            if policy.prune_unchanged:
                if op.operation == "remove":
                    if not lookup.exists:
                        status = STATUS_SKIPPED_ALREADY_ABSENT
                elif op.operation == "replace" and lookup.state == "absent":
                    status = STATUS_SKIPPED_REPLACE_ABSENT
                elif self._is_unchanged(lookup, intended_state, intended_value):
                    status = STATUS_SKIPPED_UNCHANGED
            record.status = status
            records.append(record)

            if status == STATUS_PLANNED:
                if op.row_id not in group_map:
                    group_map[op.row_id] = []
                    group_order.append(op.row_id)
                group_map[op.row_id].append(seq - 1)

        groups = [_RowGroup(row_id, group_map[row_id]) for row_id in group_order]
        return PlannedBatch(records, groups, statements, policy)

    @staticmethod
    def _is_unchanged(lookup: PathLookup, intended_state: str,
                      intended_value: Any) -> bool:
        if intended_state == "json_null":
            return lookup.state == "json_null"
        if lookup.state != "value":
            return False
        return _same_json_value(lookup.value, intended_value)

    # -- execution -----------------------------------------------------------

    def execute(self, planned: PlannedBatch,
                policy: Optional[WritePolicy] = None) -> BatchReport:
        policy = policy or planned.policy or WritePolicy()
        planned.policy = policy
        statements = planned.statements

        for group in planned.groups:
            group_records = [planned.records[i] for i in group.indices]
            sql, params = self._build_row_update(group.row_id, group_records)
            cursor, stmt = self._execute(sql, params, "row_update", statements)
            rowcount = cursor.rowcount
            for record in group_records:
                record.statement_seq = stmt.seq
                record.matched_rows = rowcount

            if rowcount is not None and rowcount >= 1:
                for record in group_records:
                    if record.status == STATUS_PLANNED:
                        record.status = STATUS_APPLIED
                continue

            self._classify_zero_match(planned, group, group_records, statements)
            failures = [r for r in group_records
                        if r.status in (STATUS_CONDITION_FAILED,
                                        STATUS_ROW_BLOCKED,
                                        STATUS_TARGET_MISSING)]
            if policy.on_condition_failure == "raise" and failures:
                raise BatchConditionError(self._report(planned), failures)

        return self._report(planned)

    def run(self, ops: Sequence[JsonOp] | JsonBatch,
            policy: Optional[WritePolicy] = None) -> BatchReport:
        if isinstance(ops, JsonBatch):
            ops = ops.ops
        planned = self.plan(ops, policy)
        return self.execute(planned, policy)

    # -- SQL construction ----------------------------------------------------

    def _build_row_update(self, row_id: Any,
                          records: list[ChangeRecord]) -> tuple[str, list]:
        q_table = quote_identifier(self.table)
        q_column = quote_identifier(self.column)
        q_pk = quote_identifier(self.pk)

        expression = q_column
        params: list[Any] = []
        for record in records:
            path_sql = record.sqlite_path
            if record.operation == "remove":
                expression = "json_remove(%s, ?)" % expression
                params.append(path_sql)
                continue

            if record.intended_state == "json_null":
                value_sql = "json(?)"
                value_param = self.dumps(None)
            else:
                value_sql = "json(?)"
                value_param = self.dumps(record.intended_value)
            func = "json_set" if record.operation == "set" else "json_replace"
            expression = "%s(%s, ?, %s)" % (func, expression, value_sql)
            params.append(path_sql)
            params.append(value_param)

        sql = "UPDATE %s SET %s = %s WHERE %s = ?" % (
            q_table, q_column, expression, q_pk)
        params.append(row_id)

        for record in records:
            guard_sql, guard_params = _guard_sql(
                q_column, record.sqlite_path,
                getattr(record, "expect_obj", None))
            if guard_sql:
                sql += " AND " + guard_sql
                params.extend(guard_params)
        return sql, params

    def _classify_zero_match(self, planned: PlannedBatch, group: _RowGroup,
                             group_records: list[ChangeRecord],
                             statements: list[StatementRecord]) -> None:
        q_table = quote_identifier(self.table)
        q_column = quote_identifier(self.column)
        q_pk = quote_identifier(self.pk)
        sql = "SELECT %s FROM %s WHERE %s = ?" % (q_column, q_table, q_pk)
        cursor, _ = self._execute(sql, [group.row_id], "recheck_select",
                                  statements)
        row = cursor.fetchone()
        if row is None:
            for record in group_records:
                record.status = STATUS_TARGET_MISSING
                record.reason = "target row %r no longer exists" % (group.row_id,)
            return

        raw = row[0]
        try:
            doc = self.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            doc = raw

        for record in group_records:
            lookup = record.path_obj.lookup(doc)  # type: ignore[attr-defined]
            record.actual_state = lookup.state
            if lookup.state in ("value", "json_null"):
                record.actual_value = lookup.value
            expect = getattr(record, "expect_obj", None)
            if expect is not None and not _expect_matches(expect, lookup):
                record.status = STATUS_CONDITION_FAILED
                record.reason = ("condition %s no longer holds; current path "
                                 "state=%s" % (expect.description(),
                                               lookup.state))
            else:
                # The row-level chained statement is atomic: a zero match means
                # a sibling guard failed (or the row vanished between plan and
                # execute), so this op's own mutation was not written either.
                record.status = STATUS_ROW_BLOCKED
                record.reason = ("row chained UPDATE matched zero rows; this "
                                 "path was not written (sibling condition or "
                                 "concurrent row change)")

    @staticmethod
    def _report(planned: PlannedBatch) -> BatchReport:
        return BatchReport(
            records=planned.records,
            statements=planned.statements,
            policy=dataclasses.asdict(planned.policy),
        )


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _segment_dict(segment: Any) -> dict:
    if isinstance(segment, Key):
        return {"type": "key", "name": segment.name}
    if isinstance(segment, Index):
        return {"type": "index", "index": segment.index}
    return {"type": "append_index"}


def _chunks(items: list, size: int):
    for start in range(0, len(items), size):
        yield items[start:start + size]
