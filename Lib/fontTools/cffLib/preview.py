"""Reconciled, per-glyph CFF preview and subroutine diagnostics.

The offline CFF incident this module addresses has three observable parts:

* every glyph must be drawn from its own fresh interpreter state, so the
  result is independent of request order and of concurrent requests;
* a truncated/shared subroutine must be reported with its own INDEX range
  and with the glyphs that actually reference it, and the dependent glyph
  must publish no outline digest;
* concurrent request results, outline digests and error attributions must be
  comparable item by item.

:class:`CFFPreviewService` is a small, dependency-light facade over
:class:`fontTools.ttLib.TTFont` and the CFF/Type2 interpreter.  It renders
every glyph into a fresh :class:`~fontTools.pens.recordingPen.RecordingPen`
(so a failure can never commit a partial outline), returns a stable outline
digest on success and a structured attribution on failure, and can run a
batch concurrently while preserving request order.

The module also provides :func:`analyze_cff` which builds the static
subroutine dependency graph (scope, INDEX range and dependent glyph names)
without rendering outlines.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from typing import Any, Iterable, Sequence
import threading

from fontTools.cffLib import CFFIndexError
from fontTools.misc.psCharStrings import (
    CharStringDecodeError,
    SimpleT2Decompiler,
)
from fontTools.pens.recordingPen import RecordingPen
from fontTools.ttLib import TTFont


def outline_digest(pen_value: Sequence[tuple[str, tuple[Any, ...]]]) -> str:
    """Return a stable 16-hex-char digest of a recorded pen value.

    The pen command sequence is fully deterministic for a given outline and
    interpreter; ``repr`` keeps integer and fixed-point coordinates exact.
    """
    return sha256(repr(list(pen_value)).encode("utf-8")).hexdigest()[:16]


def _error_dict(error: BaseException, glyph_name: str | None = None) -> dict[str, Any]:
    if isinstance(error, CharStringDecodeError):
        info = error.asDict()
    elif isinstance(error, CFFIndexError):
        info = error.asDict()
    else:
        info = {"type": type(error).__name__, "message": str(error)}
    info["glyph"] = glyph_name
    return info


class _CallEdgeScanner(SimpleT2Decompiler):
    """Tokenize/execute just enough to record callsubr/callgsubr edges.

    Outline operators are irrelevant here: the base decompiler clears the
    operand stack for operators without a handler and the hint-mask path
    still skips mask bytes correctly.  Edges encountered while scanning one
    root glyph are all attributed to that root by the caller.
    """

    def __init__(self, local_subrs, global_subrs, private):
        super().__init__(local_subrs, global_subrs, private)
        self.edges: list[tuple[str, int, int]] = []

    def op_callsubr(self, index):
        raw_operand = self.pop()
        target_index = raw_operand + self.localBias
        self.edges.append(("local-subr", target_index, raw_operand))
        subr = self.localSubrs[target_index]
        self.execute(subr)

    def op_callgsubr(self, index):
        raw_operand = self.pop()
        target_index = raw_operand + self.globalBias
        self.edges.append(("global-subr", target_index, raw_operand))
        subr = self.globalSubrs[target_index]
        self.execute(subr)


def _index_range(index_obj: Any, item_index: int) -> list[int] | None:
    try:
        start = index_obj.offsets[item_index] + index_obj.offsetBase
        end = index_obj.offsets[item_index + 1] + index_obj.offsetBase
        return [start, end]
    except Exception:
        return None


def _subr_catalog(index_obj: Any, scope: str) -> list[dict[str, Any]]:
    if index_obj is None:
        return []
    try:
        count = len(index_obj)
    except Exception:
        return []
    catalog = []
    for item_index in range(count):
        catalog.append(
            {
                "scope": scope,
                "index": item_index,
                "label": "%s#%d" % (scope, item_index),
                "range": _index_range(index_obj, item_index),
            }
        )
    return catalog


def _diagnostic_from_error(error: BaseException, target: dict[str, Any]) -> dict[str, Any]:
    diagnostic = {
        "status": "incomplete",
        "target": target,
        "error": _error_dict(error),
        "dependents": [],
    }
    if isinstance(error, CharStringDecodeError) and error.charString is not None:
        cs = error.charString
        if cs.cffIndexKind is not None and cs.cffItemIndex is not None:
            diagnostic["target"] = {
                "scope": cs.cffIndexKind,
                "index": cs.cffItemIndex,
                "label": cs.cffDescription(),
                "range": list(cs.cffRange) if cs.cffRange else None,
            }
    elif isinstance(error, CFFIndexError):
        diagnostic["target"] = {
            "scope": error.kind or target.get("scope"),
            "index": error.index if error.index is not None else target.get("index"),
            "label": target.get("label"),
            "range": list(error.range) if error.range else target.get("range"),
        }
    return diagnostic


def analyze_cff(top: Any) -> dict[str, Any]:
    """Build the dependency graph and integrity diagnostics for one CFF font.

    The report is a plain JSON-serializable dictionary::

        {
          "glyphs": [...],
          "subroutines": [{"scope", "index", "label", "range",
                           "dependents": [glyph names], "status"}],
          "edges": [{"glyph", "scope", "index", "operand"}],
          "diagnostics": [{"target", "error", "dependents"}],
          "complete": bool,
        }

    A subroutine is attributed to every glyph whose charstring (transitively)
    calls it, using the real Type2 bias and the actual INDEX objects.
    """
    char_strings = top.CharStrings
    glyph_names = list(char_strings.keys())

    global_subrs = getattr(top, "GlobalSubrs", None)
    private = getattr(top, "Private", None)
    local_subrs = None
    local_load_error = None
    if private is not None:
        try:
            local_subrs = getattr(private, "Subrs", None)
        except Exception as error:  # malformed Private/Subrs INDEX
            local_load_error = error

    catalog = _subr_catalog(local_subrs, "local-subr")
    catalog += _subr_catalog(global_subrs, "global-subr")
    subroutines: dict[tuple[str, int], dict[str, Any]] = {
        (entry["scope"], entry["index"]): dict(entry, dependents=[], status="ok")
        for entry in catalog
    }

    dependents: dict[tuple[str, int], set[str]] = {}
    edges: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []

    if local_load_error is not None:
        diagnostics.append(
            _diagnostic_from_error(
                local_load_error,
                {"scope": "local-subr", "index": None, "label": "private.Subrs"},
            )
        )

    def scan_root(root_kind: str, root_name: str, char_string: T2CharString) -> None:
        scanner = _CallEdgeScanner(
            local_subrs if local_subrs is not None else [],
            global_subrs if global_subrs is not None else [],
            private,
        )
        try:
            scanner.execute(char_string)
        except Exception as error:
            target = (
                {"scope": root_kind, "index": None, "label": root_name}
                if root_kind == "glyph"
                else {
                    "scope": root_kind,
                    "index": root_name,
                    "label": "%s#%s" % (root_kind, root_name),
                    "range": _index_range(
                        local_subrs if root_kind == "local-subr" else global_subrs,
                        root_name,
                    ),
                }
            )
            diagnostic = _diagnostic_from_error(error, target)
            diagnostics.append(diagnostic)
        for scope, target_index, raw_operand in scanner.edges:
            edges.append(
                {
                    "root": root_name,
                    "rootKind": root_kind,
                    "scope": scope,
                    "index": target_index,
                    "operand": raw_operand,
                }
            )
            if root_kind == "glyph":
                dependents.setdefault((scope, target_index), set()).add(root_name)

    # Every glyph is a root: this is the dependency attribution the service
    # reconciles requests against.
    for glyph_name in glyph_names:
        try:
            char_string = char_strings[glyph_name]
        except Exception as error:
            diagnostics.append(
                _diagnostic_from_error(
                    error, {"scope": "charstrings", "index": glyph_name,
                            "label": "glyph:%s" % glyph_name}
                )
            )
            continue
        scan_root("glyph", glyph_name, char_string)

    # Scan every subroutine itself as a root so truncated/unreachable items
    # are diagnosed even when no glyph traversal reached them.
    for entry in catalog:
        index_obj = (
            local_subrs if entry["scope"] == "local-subr" else global_subrs
        )
        try:
            subr = index_obj[entry["index"]]
        except Exception as error:
            diagnostics.append(_diagnostic_from_error(error, entry))
            continue
        scan_root(entry["scope"], entry["index"], subr)

    for key, names in dependents.items():
        if key in subroutines:
            subroutines[key]["dependents"] = sorted(names)
        else:
            # The call resolved outside the catalogued INDEX (e.g. a corrupted
            # bias index); keep the edge visible in the report.
            scope, index = key
            subroutines[key] = {
                "scope": scope,
                "index": index,
                "label": "%s#%d" % (scope, index),
                "range": None,
                "dependents": sorted(names),
                "status": "unresolved-reference",
            }

    # Attach dependent glyph lists to diagnostics that name a subroutine.
    for diagnostic in diagnostics:
        target = diagnostic.get("target") or {}
        key = (target.get("scope"), target.get("index"))
        if key in dependents:
            diagnostic["dependents"] = sorted(dependents[key])
        elif key in subroutines:
            diagnostic["dependents"] = list(subroutines[key]["dependents"])

    # The same damaged item is observed once through its dependent glyph
    # root and once when scanned as a subroutine root; keep one stable
    # attribution record per target/error kind.
    unique_diagnostics: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for diagnostic in diagnostics:
        target = diagnostic.get("target") or {}
        error = diagnostic.get("error") or {}
        key = (
            target.get("scope"),
            str(target.get("index")),
            error.get("type"),
            error.get("offset"),
        )
        if key in seen:
            continue
        seen.add(key)
        unique_diagnostics.append(diagnostic)

    for diagnostic in unique_diagnostics:
        target = diagnostic.get("target") or {}
        key = (target.get("scope"), target.get("index"))
        if key in subroutines:
            subroutines[key]["status"] = "incomplete"

    return {
        "glyphs": glyph_names,
        "subroutines": [subroutines[key] for key in sorted(subroutines)],
        "edges": edges,
        "diagnostics": unique_diagnostics,
        "complete": not unique_diagnostics,
    }


@dataclass
class PreviewRecord:
    """One reconciled preview result for a single glyph request."""

    name: str
    status: str = "ok"  # "ok" or "error"
    digest: str | None = None
    operations: int | None = None
    width: Any = None
    error: dict[str, Any] | None = None
    trace: list[dict[str, Any]] | None = field(default=None)
    order: int | None = None
    requestId: Any = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "digest": self.digest,
            "operations": self.operations,
            "width": self.width,
            "error": self.error,
            "trace": self.trace,
            "order": self.order,
            "requestId": self.requestId,
        }


def load_font(source: Any) -> TTFont:
    if isinstance(source, TTFont):
        return source
    if isinstance(source, (bytes, bytearray)):
        return TTFont(BytesIO(bytes(source)))
    if isinstance(source, (BytesIO,)):
        source.seek(0)
        return TTFont(source)
    if isinstance(source, (str, Path)):
        return TTFont(str(source))
    raise TypeError("unsupported font source: %r" % type(source))


class CFFPreviewService:
    """Thread-safe-ish preview facade with per-glyph isolation and reports.

    The service owns one :class:`TTFont` and glyph set.  Each ``preview`` call
    creates a fresh recording pen and a fresh Type2 outline extractor; the
    engine additionally serializes access to each cached charstring and to
    the shared CFF INDEX file cursor.  Batch results are returned in request
    order even when executed with a thread pool.
    """

    def __init__(self, source: Any = None, *, font: TTFont | None = None):
        self.font = font if font is not None else load_font(source)
        self.glyphSet = self.font.getGlyphSet()
        cff_table = self.font["CFF "] if "CFF " in self.font else self.font.get("CFF2")
        if cff_table is None or not getattr(cff_table, "cff", None):
            raise ValueError("font has no CFF/CFF2 table")
        self.cff = cff_table.cff
        self.top = list(self.cff.values())[0]
        self._report: dict[str, Any] | None = None
        self._reportLock = threading.Lock()

    def glyph_names(self) -> list[str]:
        return list(self.font.getGlyphOrder())

    def dependency_report(self, *, refresh: bool = False) -> dict[str, Any]:
        if self._report is None or refresh:
            with self._reportLock:
                if self._report is None or refresh:
                    self._report = analyze_cff(self.top)
        return self._report

    def diagnose(self) -> dict[str, Any]:
        return self.dependency_report(refresh=True)

    def _attribution(self, error: BaseException, glyph_name: str) -> dict[str, Any]:
        info = _error_dict(error, glyph_name)
        try:
            report = self.dependency_report()
        except Exception:
            return info
        target_key = None
        if isinstance(error, CharStringDecodeError) and error.charString is not None:
            cs = error.charString
            if cs.cffIndexKind in ("local-subr", "global-subr"):
                target_key = (cs.cffIndexKind, cs.cffItemIndex)
        if target_key is None:
            chain = info.get("callChain") or []
            for frame in reversed(chain):
                if isinstance(frame, str) and (
                    frame.startswith("local-subr#") or frame.startswith("global-subr#")
                ):
                    scope, index_text = frame.split("#", 1)
                    try:
                        target_key = (scope, int(index_text))
                    except ValueError:
                        target_key = None
                    break
        if target_key is not None:
            for subr in report["subroutines"]:
                if (subr["scope"], subr["index"]) == target_key:
                    info["subroutine"] = {
                        "scope": subr["scope"],
                        "index": subr["index"],
                        "label": subr["label"],
                        "range": subr["range"],
                        "dependents": list(subr["dependents"]),
                    }
                    break
            for diagnostic in report["diagnostics"]:
                target = diagnostic.get("target") or {}
                if (target.get("scope"), target.get("index")) == target_key:
                    info["diagnostic"] = {
                        "status": diagnostic["status"],
                        "dependents": list(diagnostic.get("dependents", [])),
                    }
                    break
        return info

    def preview(
        self,
        name: str,
        *,
        trace: bool = False,
        requestId: Any = None,
    ) -> PreviewRecord:
        trace_records: list[dict[str, Any]] | None = [] if trace else None
        record = PreviewRecord(name=name, requestId=requestId)
        try:
            char_string = self.top.CharStrings[name]
            pen = RecordingPen()
            char_string.draw(
                pen,
                getattr(self.glyphSet, "blender", None),
                trace=trace_records,
            )
        except Exception as error:  # malformed subr / truncated bytecode
            record.status = "error"
            record.error = self._attribution(error, name)
            if trace_records is not None:
                record.trace = trace_records
            return record
        record.status = "ok"
        record.digest = outline_digest(pen.value)
        record.operations = len(pen.value)
        record.width = getattr(char_string, "width", None)
        if trace_records is not None:
            record.trace = trace_records
        return record

    def preview_many(
        self,
        names: Iterable[str] | None = None,
        *,
        concurrency: int = 1,
        trace: bool = False,
    ) -> list[PreviewRecord]:
        requested = list(names) if names is not None else self.glyph_names()
        results: list[PreviewRecord | None] = [None] * len(requested)
        if concurrency <= 1:
            for order, name in enumerate(requested):
                record = self.preview(name, trace=trace)
                record.order = order
                results[order] = record
            return results  # type: ignore[return-value]
        with ThreadPoolExecutor(max_workers=max(1, concurrency)) as executor:
            futures = {
                executor.submit(self.preview, name, trace=trace): order
                for order, name in enumerate(requested)
            }
            for future in as_completed(futures):
                order = futures[future]
                record = future.result()
                record.order = order
                results[order] = record
        return results  # type: ignore[return-value]

    @staticmethod
    def digest_map(records: Iterable[PreviewRecord]) -> dict[str, str | None]:
        return {record.name: record.digest for record in records}

    @staticmethod
    def reconcile(
        actual: Sequence[PreviewRecord],
        reference: Sequence[PreviewRecord] | Mapping[str, Any],
    ) -> dict[str, Any]:
        """Compare two report orderings (or a digest/reference mapping).

        Returns an item-by-item reconciliation with per-glyph status and
        digest equality plus an overall ``ok`` flag.
        """
        if isinstance(reference, Sequence) and not isinstance(reference, (str, bytes)):
            reference_map = {record.name: record for record in reference}
        else:
            reference_map = dict(reference)  # type: ignore[arg-type]

        items = []
        ok = True
        for record in actual:
            expected = reference_map.get(record.name)
            if isinstance(expected, PreviewRecord):
                expected_status = expected.status
                expected_digest = expected.digest
            else:
                expected_status = "ok" if expected is not None else "missing"
                expected_digest = expected if isinstance(expected, str) else None
            status_match = record.status == expected_status
            digest_match = (
                record.digest == expected_digest
                if expected_status == "ok" and record.status == "ok"
                else record.status == expected_status
            )
            item_ok = status_match and digest_match
            ok = ok and item_ok
            items.append(
                {
                    "name": record.name,
                    "status": record.status,
                    "expectedStatus": expected_status,
                    "digest": record.digest,
                    "expectedDigest": expected_digest,
                    "statusMatch": status_match,
                    "digestMatch": digest_match,
                    "match": item_ok,
                    "errorType": (record.error or {}).get("type"),
                    "subroutine": (record.error or {}).get("subroutine"),
                }
            )
        return {"ok": ok, "items": items}

    def close(self) -> None:
        reader = getattr(self.font, "reader", None)
        if reader is not None and hasattr(reader, "file"):
            try:
                reader.file.close()
            except Exception:
                pass

    def __enter__(self) -> "CFFPreviewService":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def preview_cff_bytes(
    data: bytes,
    names: Iterable[str] | None = None,
    *,
    concurrency: int = 1,
) -> list[dict[str, Any]]:
    """Convenience entry point used by replay scripts and checks."""
    service = CFFPreviewService(BytesIO(data))
    try:
        records = service.preview_many(names, concurrency=concurrency)
        return [record.as_dict() for record in records]
    finally:
        service.close()
