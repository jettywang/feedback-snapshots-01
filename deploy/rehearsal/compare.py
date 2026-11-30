"""Compare two adapter profiles operation by operation."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from .common import sorted_unique


def _index(run: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    index = {}
    for sample in run["samples"]:
        for operation in sample["operations"]:
            index[(sample["sample_id"], operation["operation_id"])] = {
                "sample": sample,
                "operation": operation,
            }
    return index


def _request_facts(operation: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    primary = operation.get("primary_request")
    if not primary:
        return None
    return {
        "category": operation.get("category"),
        "root": primary["operation_root"],
        "path": primary["operation_path"],
        "signature": primary["signature_sha256"],
        "scope_kind": primary["scope"]["kind"],
        "sources": primary["scope"]["sources"],
        "targets": primary["scope"]["targets"],
        "urls": primary["scope"]["urls"],
        "datastores": primary["scope"]["datastores"],
        "formats": primary["scope"]["formats"],
        "options": primary["scope"]["options"],
        "namespaces": primary["namespaces"],
    }


def _capability_facts(operation: Dict[str, Any]) -> Dict[str, Any]:
    capabilities = operation.get("capabilities") or {}
    return {
        "required": capabilities.get("required", []),
        "asserted": [item["capability"] for item in capabilities.get("asserted", [])],
        "enforced_missing": capabilities.get("enforced_missing", []),
        "implied_missing": capabilities.get("implied_missing", []),
        "unadvertised_namespaces": capabilities.get("unadvertised_namespaces", []),
        "vendor_rpc_unasserted": capabilities.get("vendor_rpc_unasserted", False),
    }


def _differences(before: Dict[str, Any], after: Dict[str, Any]) -> List[Dict[str, Any]]:
    changes = []
    for field in (
        "category",
        "root",
        "path",
        "signature",
        "scope_kind",
        "sources",
        "targets",
        "urls",
        "datastores",
        "formats",
        "options",
        "namespaces",
    ):
        if before[field] != after[field]:
            changes.append(
                {
                    "field": field,
                    "before": before[field],
                    "after": after[field],
                }
            )
    return changes


def _capability_changes(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "added_required": [cap for cap in after["required"] if cap not in before["required"]],
        "removed_required": [cap for cap in before["required"] if cap not in after["required"]],
        "became_enforced_missing": [
            cap for cap in after["enforced_missing"] if cap not in before["enforced_missing"]
        ],
        "cleared_enforced_missing": [
            cap for cap in before["enforced_missing"] if cap not in after["enforced_missing"]
        ],
        "new_implied_missing": [
            cap for cap in after["implied_missing"] if cap not in before["implied_missing"]
        ],
        "new_unadvertised_namespaces": [
            ns for ns in after["unadvertised_namespaces"] if ns not in before["unadvertised_namespaces"]
        ],
        "vendor_rpc_unasserted": after.get("vendor_rpc_unasserted", False),
        "vendor_rpc": after.get("vendor_rpc", False),
    }


def _missing_text(operation: Dict[str, Any]) -> str:
    capabilities = operation.get("capabilities") or {}
    missing = capabilities.get("enforced_missing") or []
    if missing:
        return ", ".join(missing)
    missing = capabilities.get("implied_missing") or []
    if missing:
        return ", ".join(missing)
    error = operation.get("error") or {}
    if error.get("message"):
        return error["message"]
    return "an undeclared capability"


def _decision(
    operation: Dict[str, Any],
    changes: List[Dict[str, Any]],
    before_operation: Optional[Dict[str, Any]],
) -> Tuple[str, str]:
    status = operation["status"]
    category = operation.get("category")
    if status == "unavailable":
        if before_operation and before_operation["status"] not in ("unavailable", "absent"):
            return "re-approve", "Manager method disappeared from the candidate adapter."
        return "not-offered", "Neither adapter exposes this manager method with these arguments."
    if (
        status == "ok"
        and not changes
        and (operation.get("capabilities") or {}).get("vendor_rpc_unasserted")
    ):
        return "re-approve", (
            "Vendor RPC with no runtime capability assertion; syntax and model "
            "support must be approved explicitly."
        )
    if status in ("capability-error", "error"):
        before_ok = bool(
            before_operation
            and before_operation.get("status") == "ok"
            and before_operation.get("primary_request")
        )
        if before_ok:
            return "blocked", (
                "Regression: v1 produced this request, but v2 fails closed because the device "
                "does not declare %s." % _missing_text(operation)
            )
        return "blocked", (
            "Both adapter versions fail closed because the device does not declare %s."
            % _missing_text(operation)
        )
    implied_missing = (operation.get("capabilities") or {}).get("implied_missing") or []
    new_in_v2 = not before_operation or before_operation.get("status") == "unavailable"
    if implied_missing and (changes or new_in_v2):
        return "blocked", (
            "v2 would emit %s, which the device does not declare; do not grant this "
            "method until the capability is verified." % ", ".join(implied_missing)
        )
    if new_in_v2:
        if operation.get("category") == "read":
            return "re-approve", (
                "New read path in v2: no v1 approval exists, so grant it explicitly."
            )
        return "re-approve", (
            "New manager method/argument in v2; it has no v1 approval to grandfather."
        )
    if not before_operation.get("primary_request") and before_operation.get("status") != "ok":
        return "re-approve", "v1 could not produce this request, but v2 can; first approval is needed."
    caps = operation.get("capabilities") or {}
    if caps.get("vendor_rpc") and changes:
        return "re-approve", (
            "Vendor RPC changed and carries no runtime capability assertion; "
            "approve the RPC syntax and model scope explicitly."
        )
    if category == "read" and not changes:
        return "keep-old-approval", "Read request, required capabilities and scope are unchanged."
    if not changes:
        return "keep-old-approval", "Request, required capabilities and scope are unchanged."
    categories = {change["field"] for change in changes}
    if "availability" in categories:
        return "re-approve", "Manager method availability changed."
    if "category" in categories or "root" in categories:
        return "re-approve", "Request category or RPC root changed."
    if "signature" in categories or "path" in categories:
        return "re-approve", "Request payload or element path changed."
    if categories & {"datastores", "sources", "targets", "urls", "scope_kind"}:
        return "re-approve", "Operation scope (datastores or URLs) changed."
    return "re-approve", "Required capabilities changed."


def compare_runs(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    before_index = _index(before)
    after_index = _index(after)
    keys = []
    for key in list(after_index.keys()) + list(before_index.keys()):
        if key not in keys:
            keys.append(key)
    keys.sort()

    rows = []
    counts: Dict[str, int] = {}
    for key in keys:
        before_entry = before_index.get(key)
        after_entry = after_index.get(key)
        sample = (after_entry or before_entry)["sample"]
        before_sample = before_entry["sample"] if before_entry else sample
        after_sample = after_entry["sample"] if after_entry else sample
        after_operation = (after_entry or {}).get("operation")
        before_operation = (before_entry or {}).get("operation")

        before_facts = _request_facts(before_operation) if before_operation else None
        after_facts = _request_facts(after_operation) if after_operation else None
        before_caps = _capability_facts(before_operation) if before_operation else {
            "required": [],
            "asserted": [],
            "enforced_missing": [],
            "implied_missing": [],
            "unadvertised_namespaces": [],
            "vendor_rpc_unasserted": False,
            "vendor_rpc": False,
        }
        after_caps = _capability_facts(after_operation) if after_operation else before_caps

        if before_facts and after_facts:
            changes = _differences(before_facts, after_facts)
        elif before_facts is None and after_facts is None:
            changes = []
        else:
            changes = [
                {
                    "field": "availability",
                    "before": "present" if before_facts else "absent",
                    "after": "present" if after_facts else "absent",
                }
            ]

        capability_changes = _capability_changes(before_caps, after_caps)
        decision_source = after_operation or before_operation
        decision, reason = _decision(decision_source, changes, before_operation)
        counts[decision] = counts.get(decision, 0) + 1

        rows.append(
            {
                "sample_id": sample["sample_id"],
                "sample_label": sample["label"],
                "operation_id": decision_source["operation_id"],
                "method": decision_source["method"],
                "approval_family": decision_source.get("approval_family"),
                "before": {
                    "status": before_operation["status"] if before_operation else "absent",
                    "handler_class": before_sample["resolved_handler_class"] if before_entry else None,
                    "operation_class": before_operation.get("operation_class") if before_operation else None,
                    "request": before_facts,
                    "capabilities": before_caps,
                },
                "after": {
                    "status": after_operation["status"] if after_operation else "absent",
                    "handler_class": after_sample["resolved_handler_class"] if after_entry else None,
                    "operation_class": after_operation.get("operation_class") if after_operation else None,
                    "request": after_facts,
                    "capabilities": after_caps,
                },
                "changes": changes,
                "capability_changes": capability_changes,
                "decision": decision,
                "reason": reason,
            }
        )

    samples = []
    for before_sample in before["samples"]:
        after_sample = next(
            sample for sample in after["samples"] if sample["sample_id"] == before_sample["sample_id"]
        )
        sample_rows = [row for row in rows if row["sample_id"] == before_sample["sample_id"]]
        samples.append(
            {
                "sample_id": before_sample["sample_id"],
                "label": before_sample["label"],
                "before_handler": before_sample["resolved_handler_class"],
                "after_handler": after_sample["resolved_handler_class"],
                "handler_changed": before_sample["resolved_handler_class"] != after_sample["resolved_handler_class"],
                "capability_profile": before_sample["server_capabilities"],
                "counts": {
                    decision: sum(1 for row in sample_rows if row["decision"] == decision)
                    for decision in ("keep-old-approval", "re-approve", "blocked", "not-offered")
                },
            }
        )

    return {
        "before_profile": before["profile"],
        "after_profile": after["profile"],
        "counts": {
            decision: counts.get(decision, 0)
            for decision in ("keep-old-approval", "re-approve", "blocked", "not-offered")
        },
        "samples": samples,
        "operations": rows,
    }
