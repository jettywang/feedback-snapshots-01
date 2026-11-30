"""Execute the operation catalog against real handlers without a transport."""

from __future__ import annotations

from typing import Any, Dict, List

from ncclient.operations import MissingCapabilityError, RaiseMode
from ncclient.operations.rpc import RPC

from .analysis import required_capability_report, summarize_request
from .offline import OfflineViolation, forbid_network
from .profile import load_profile, make_handler, operation_specs
from .session import RecordingSession


class ProbeFailure(OfflineViolation):
    pass


def _resolve_operation(handler, method: str):
    vendor_operations = handler.add_additional_operations() if handler else {}
    if method in vendor_operations:
        return vendor_operations[method], "vendor"
    from ncclient import manager

    if method in manager.OPERATIONS:
        return manager.OPERATIONS[method], "standard"
    return None, "missing"


def run_probe(handler, session: RecordingSession, spec: Dict[str, Any]) -> Dict[str, Any]:
    operation_class, source = _resolve_operation(handler, spec["method"])
    if operation_class is None:
        return {
            "operation_id": spec["operation_id"],
            "method": spec["method"],
            "approval_family": spec.get("approval_family"),
            "status": "unavailable",
            "operation_class": None,
            "operation_source": "missing",
            "error": {
                "type": "NoSuchOperation",
                "message": "handler and standard manager do not expose %r" % spec["method"],
            },
            "requests": [],
        }

    result: Dict[str, Any] = {
        "operation_id": spec["operation_id"],
        "method": spec["method"],
        "approval_family": spec.get("approval_family"),
        "operation_class": operation_class.__module__ + "." + operation_class.__name__,
        "operation_source": source,
        "status": "ok",
        "requests": [],
    }

    try:
        operation = operation_class(
            session,
            handler,
            async_mode=True,
            timeout=10,
            raise_mode=RaiseMode.ALL,
        )
        return_value = operation.request(*spec.get("args", []), **spec.get("kwargs", {}))
        if return_value is not None and spec["method"] == "close_session":
            result["transport_closed"] = session.closed
    except MissingCapabilityError as exc:
        result["status"] = "capability-error"
        result["error"] = {"type": type(exc).__name__, "message": str(exc)}
    except OfflineViolation:
        raise
    except TypeError as exc:
        message = str(exc)
        if "unexpected keyword argument" in message:
            result["status"] = "unavailable"
            result["operation_source"] = "argument-unsupported"
            result["error"] = {
                "type": "ArgumentUnsupported",
                "message": "this adapter version does not accept the probe arguments: %s" % message,
            }
        else:
            result["status"] = "error"
            result["error"] = {"type": type(exc).__name__, "message": message}
    except Exception as exc:  # noqa: BLE001 - rehearsal records the exact failure
        result["status"] = "error"
        result["error"] = {"type": type(exc).__name__, "message": str(exc)}

    advertised = list(session.server_capabilities)
    requests = []
    for position, xml_text in enumerate(session.sent):
        summary = summarize_request(xml_text, advertised)
        summary["position"] = position
        requests.append(summary)
    result["requests"] = requests

    asserted_checks = list(session.server_capabilities.checks)
    result["capability_assertions"] = asserted_checks

    if requests:
        first = requests[0]
        result["primary_request"] = first
        result["capabilities"] = required_capability_report(
            asserted_checks,
            first["implied_capabilities"],
            advertised,
            first["namespaces"],
            first["operation_root"]["local"],
        )
        result["scope"] = first["scope"]
        result["category"] = first["category"]
    else:
        result["primary_request"] = None
        result["capabilities"] = required_capability_report(
            asserted_checks,
            [],
            advertised,
            [],
            spec["method"],
        )
        result["scope"] = None
        result["category"] = "none"

    return result


def run_profile(config_path: str) -> Dict[str, Any]:
    profile = load_profile(config_path)
    samples = profile["_samples"]
    results: List[Dict[str, Any]] = []

    with forbid_network() as guard:
        for sample in samples:
            handler_name, handler, params = make_handler(profile, sample)
            specs = operation_specs(profile, sample)
            sample_result = {
                "sample_id": sample["sample_id"],
                "label": sample["label"],
                "native_handler": sample["native_handler"],
                "resolved_handler": handler_name,
                "resolved_handler_class": type(handler).__name__,
                "device_params": params,
                "server_capabilities": list(sample["server_capabilities"]),
                "operations": [],
            }
            for spec in specs:
                session = RecordingSession(
                    sample_result["server_capabilities"] or [],
                    handler.get_capabilities(),
                )
                probe = run_probe(handler, session, spec)
                probe["server_capabilities"] = list(session.server_capabilities)
                sample_result["operations"].append(probe)
            results.append(sample_result)

    return {
        "profile": {
            "profile_id": profile["profile_id"],
            "label": profile["label"],
            "version": profile["version"],
            "description": profile.get("description"),
            "adapter": profile.get("adapter"),
            "transport": profile.get("transport"),
            "config_path": profile["_config_path"],
        },
        "network_guard": guard.as_dict(),
        "samples": results,
    }
