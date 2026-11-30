"""Render the human-readable rehearsal result."""

from __future__ import annotations

from typing import Any, Dict, List

from .common import rehearsal_path

DECISION_TITLES = {
    "keep-old-approval": "Keep old approval",
    "re-approve": "Re-approve before rollout",
    "blocked": "Blocked by device capability gap",
    "not-offered": "Not offered by adapter",
}

DECISION_ORDER = ["re-approve", "blocked", "not-offered", "keep-old-approval"]


def _fmt_list(values: List[str]) -> str:
    return ", ".join(values) if values else "-"


def _fmt_scope(request: Dict[str, Any]) -> str:
    if not request:
        return "-"
    scope = request
    parts = [scope["scope_kind"]]
    if scope["datastores"]:
        parts.append("datastores=" + "/".join(scope["datastores"]))
    if scope["urls"]:
        parts.append("urls=" + "/".join(scope["urls"]))
    if scope["formats"]:
        parts.append("format=" + "/".join(scope["formats"]))
    if scope["options"]:
        parts.append(
            "options=" + ",".join("%s:%s" % item for item in sorted(scope["options"].items()))
        )
    return "; ".join(parts)


def _fmt_request(request: Dict[str, Any]) -> str:
    if not request:
        return "-"
    root = request["root"]
    namespace = root["namespace"] or ""
    if namespace.startswith("urn:ietf:params:xml:ns:netconf:base") or not namespace:
        name = root["local"]
    else:
        name = "{%s}%s" % (namespace, root["local"])
    return "%s (%s)" % (name, request["category"])


def _fmt_changes(changes: List[Dict[str, Any]]) -> str:
    if not changes:
        return "-"
    return "; ".join(
        "%s: %s -> %s" % (change["field"], change["before"], change["after"])
        for change in changes
    )


def render_markdown(result: Dict[str, Any], receipts: List[Dict[str, Any]], replay_only: bool = False) -> str:
    before = result["before_profile"]
    after = result["after_profile"]
    counts = result["counts"]
    lines = []
    lines.append("# Adapter upgrade rehearsal")
    lines.append("")
    lines.append(
        "Offline comparison of `%s` (%s) against `%s` (%s). No device connection is opened; "
        "requests are captured from real manager operations against an in-memory session."
        % (before["label"], before["profile_id"], after["label"], after["profile_id"])
    )
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Decision | Operations |")
    lines.append("| --- | ---: |")
    for decision in DECISION_ORDER:
        lines.append("| %s | %d |" % (DECISION_TITLES[decision], counts.get(decision, 0)))
    lines.append("")

    lines.append("## Device samples")
    lines.append("")
    lines.append("| Sample | v1 handler | v2 handler | Handler changed | Old approval | Re-approve | Blocked | Not offered |")
    lines.append("| --- | --- | --- | --- | ---: | ---: | ---: | ---: |")
    for sample in result["samples"]:
        sample_counts = sample["counts"]
        lines.append(
            "| %s | %s | %s | %s | %d | %d | %d | %d |"
            % (
                sample["label"],
                sample["before_handler"],
                sample["after_handler"],
                "yes" if sample["handler_changed"] else "no",
                sample_counts.get("keep-old-approval", 0),
                sample_counts.get("re-approve", 0),
                sample_counts.get("blocked", 0),
                sample_counts.get("not-offered", 0),
            )
        )
    lines.append("")

    for decision in DECISION_ORDER:
        rows = [row for row in result["operations"] if row["decision"] == decision]
        if not rows:
            continue
        lines.append("## %s" % DECISION_TITLES[decision])
        lines.append("")
        lines.append("| Sample | Operation ID | Manager method | v1 request | v2 request | v2 scope | Why |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for row in rows:
            lines.append(
                "| %s | `%s` | `%s` | %s | %s | %s | %s |"
                % (
                    row["sample_label"],
                    row["operation_id"],
                    row["method"],
                    _fmt_request(row["before"]["request"]),
                    _fmt_request(row["after"]["request"]),
                    _fmt_scope(row["after"]["request"]),
                    row["reason"],
                )
            )
        lines.append("")

    lines.append("## Detailed changes")
    lines.append("")
    for row in result["operations"]:
        if not row["changes"] and not any(
            row["capability_changes"].get(key)
            for key in (
                "added_required",
                "removed_required",
                "became_enforced_missing",
                "cleared_enforced_missing",
                "new_implied_missing",
                "new_unadvertised_namespaces",
            )
        ):
            continue
        lines.append("### %s / `%s`" % (row["sample_label"], row["method"]))
        lines.append("")
        lines.append("- Decision: **%s** - %s" % (DECISION_TITLES[row["decision"]], row["reason"]))
        lines.append("- v1 class: `%s`" % (row["before"]["operation_class"] or "-"))
        lines.append("- v2 class: `%s`" % (row["after"]["operation_class"] or "-"))
        lines.append("- v1 request: %s" % _fmt_request(row["before"]["request"]))
        lines.append("- v2 request: %s" % _fmt_request(row["after"]["request"]))
        lines.append("- v1 required capabilities: %s" % _fmt_list(row["before"]["capabilities"]["required"]))
        lines.append("- v2 required capabilities: %s" % _fmt_list(row["after"]["capabilities"]["required"]))
        lines.append("- v2 trapped by missing capability: %s" % _fmt_list(row["after"]["capabilities"]["enforced_missing"]))
        lines.append("- v2 implied but unasserted gaps: %s" % _fmt_list(row["after"]["capabilities"]["implied_missing"]))
        if row["after"]["capabilities"]["unadvertised_namespaces"]:
            lines.append(
                "- v2 vendor namespaces not advertised: %s"
                % _fmt_list(row["after"]["capabilities"]["unadvertised_namespaces"])
            )
        if row["changes"]:
            lines.append("- Changed facts: %s" % _fmt_changes(row["changes"]))
        lines.append("")

    if receipts:
        lines.append("## Historical receipts")
        lines.append("")
        lines.append(
            "Receipts stay bound to the handler that captured them. `Pinned replay` re-reads "
            "the reply under that handler. `Candidate replay` shows what the upgraded adapter "
            "would do with the same bytes."
        )
        lines.append("")
        lines.append("| Receipt | Captured by | Pinned replay | Generic replay | Candidate replay | Meaning |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for receipt in receipts:
            pinned = receipt["pinned"]
            candidate = receipt["candidate"]
            generic = receipt.get("generic_fallback", {})
            if pinned.get("status") != "parsed":
                meaning = "needs review"
            elif generic.get("status") != "parsed":
                meaning = "vendor interpretation required"
            else:
                meaning = "keep as historical evidence"
            lines.append(
                "| %s | %s | %s | %s | %s | %s |"
                % (
                    receipt["receipt_id"],
                    receipt["captured_handler_class"],
                    pinned.get("status", "-"),
                    generic.get("status", "-"),
                    candidate.get("status", "-"),
                    meaning,
                )
            )
        lines.append("")
        lines.append("### Replay details")
        lines.append("")
        for receipt in receipts:
            lines.append("#### %s" % receipt["receipt_id"])
            lines.append("")
            lines.append("- Payload: `%s` (sha256 `%s`)" % (receipt["payload"], receipt["payload_sha256"]))
            lines.append("- Pinned handler: `%s` -> %s" % (receipt["captured_handler_class"], receipt["pinned"]))
            lines.append("- Generic handler: -> %s" % receipt.get("generic_fallback"))
            lines.append(
                "- Candidate handler: `%s` -> %s"
                % (receipt["candidate"].get("handler"), receipt["candidate"])
            )
            if receipt.get("notes"):
                lines.append("- Note: %s" % receipt["notes"])
            lines.append("")

    lines.append("## Approval rule")
    lines.append("")
    lines.append("- Reads whose RPC category, required capabilities and scope are unchanged keep the old approval.")
    lines.append("- Any change to request category, RPC root, payload, element path, datastore/URL scope or required capabilities needs re-approval.")
    lines.append("- A candidate adapter that fails on a capability the device does not declare stays blocked; do not grant it by method name.")
    lines.append("- Historical receipts are replayed with their capturing handler; use the candidate replay only to decide whether a new handler must retain the old interpretation.")
    lines.append("")
    return "\n".join(lines)
