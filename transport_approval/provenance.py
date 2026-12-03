"""Trace where each typed transport attribute really comes from.

For every attribute visible on a (possibly layered) stream we record three
distinct facts, because the same displayed name can be backed by different
objects:

* **wrap** – the outermost provider whose ``extra_attributes`` mapping exposes
  the getter at all,
* **selection** – the provider that survives a merge/override when several
  layers advertise the same key,
* **materialization** – the concrete object the winning getter actually calls
  and the value (or failure) it returns when invoked.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from transport_approval.names import attr_name


@dataclass
class TraceRecord:
    phase: str
    provider_id: str
    attribute: str
    detail: str = ""


@dataclass
class AttributeEvidence:
    attribute: str
    key: object
    wrapping_layer: str
    selected_by: str
    materialized_by: str | None
    value: Any
    available: bool
    error: str | None
    source_object: object | None = None
    getter_trace: list[TraceRecord] = field(default_factory=list)


def provider_id(layer: object) -> str:
    for attr in ("stream_id", "provider_id", "session_id"):
        ident = getattr(layer, attr, None)
        if ident is not None:
            return str(ident)
    return type(layer).__name__


def trace_getter_calls(call_log: Any) -> list[TraceRecord]:
    return [
        TraceRecord(
            phase=phase,
            provider_id=ident,
            attribute=attr_name(attribute) if attribute is not None else "<mapping>",
        )
        for ident, phase, attribute in getattr(call_log, "records", [])
    ]


def _stapled_halves(layer: object) -> list[tuple[str, object]]:
    if not all(hasattr(layer, name) for name in ("send_stream", "receive_stream")):
        return []
    return [
        ("send", layer.send_stream),
        ("receive", layer.receive_stream),
    ]


def collect_evidence(
    stream: object,
    *,
    allowed_keys: set[object] | None = None,
    call_log: Any | None = None,
) -> list[AttributeEvidence]:
    """Resolve every visible attribute to concrete, identity-bound evidence."""

    # First provider (outermost) to expose each key = wrapping evidence.
    wrapping: dict[object, str] = {}
    # Winning provider object + getter after all merges/overrides.
    selected: dict[object, tuple[object, Callable[[], Any]]] = {}
    _resolve(stream, wrapping, selected)

    evidence: list[AttributeEvidence] = []
    for key, (winner, getter) in selected.items():
        if allowed_keys is not None and key not in allowed_keys:
            continue

        name = attr_name(key)
        winner_id = provider_id(winner)
        try:
            value = getter()
        except Exception as exc:  # noqa: BLE001 - evidence captures any failure
            evidence.append(
                AttributeEvidence(
                    attribute=name,
                    key=key,
                    wrapping_layer=wrapping[key],
                    selected_by=winner_id,
                    materialized_by=None,
                    value=None,
                    available=False,
                    error=f"{type(exc).__name__}: {exc}",
                    source_object=winner,
                    getter_trace=_log_snapshot(call_log, name),
                )
            )
            continue

        evidence.append(
            AttributeEvidence(
                attribute=name,
                key=key,
                wrapping_layer=wrapping[key],
                selected_by=winner_id,
                materialized_by=winner_id,
                value=value,
                available=True,
                error=None,
                source_object=winner,
                getter_trace=_log_snapshot(call_log, name),
            )
        )

    return evidence


def _resolve(
    layer: object,
    wrapping: dict[object, str],
    selected: dict[object, tuple[object, Callable[[], Any]]],
) -> None:
    halves = _stapled_halves(layer)
    if halves:
        # Mirrors StapledByteStream: send merged first, receive overrides.
        for _role, half in halves:
            _resolve(half, wrapping, selected)
        return

    ident = provider_id(layer)
    mapping: Mapping[object, Callable[[], Any]] = layer.extra_attributes
    for key, getter in mapping.items():
        wrapping.setdefault(key, ident)
        selected[key] = (layer, getter)

    wrapped = getattr(layer, "transport_stream", None)
    if wrapped is not None:
        _resolve(wrapped, wrapping, selected)


def _log_snapshot(call_log: Any, attribute: str) -> list[TraceRecord]:
    if call_log is None:
        return []
    return [
        record
        for record in trace_getter_calls(call_log)
        if record.attribute == attribute
    ]


def explain_evidence(item: AttributeEvidence) -> str:
    """Human-readable provenance split across the three layers."""

    status = "available" if item.available else f"unavailable ({item.error})"
    return (
        f"{item.attribute}: wrap={item.wrapping_layer} "
        f"-> selection={item.selected_by} "
        f"-> value={item.materialized_by} [{status}]"
    )
