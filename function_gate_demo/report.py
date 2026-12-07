from __future__ import annotations

from typing import Any

from .errors import (
    UnconfirmedArity,
    UnconfirmedImplementation,
    UnregisteredFunction,
)

DENY_CODES = (
    UnregisteredFunction.code,
    UnconfirmedArity.code,
    UnconfirmedImplementation.code,
)


def _table(rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return ["  (no rows)"]
    headers = list(rows[0].keys())
    widths = {
        header: max(len(header), *(len(str(row.get(header, ""))) for row in rows))
        for header in headers
    }
    line = "  " + " | ".join(header.ljust(widths[header]) for header in headers)
    separator = "  " + "-+-".join("-" * widths[header] for header in headers)
    body = [
        "  "
        + " | ".join(str(row.get(header, "")).ljust(widths[header]) for header in headers)
        for row in rows
    ]
    return [line, separator, *body]


def _checks_table(checks: list[dict[str, Any]]) -> list[str]:
    lines = []
    for check in checks:
        status = "CONFIRMED" if check["confirmed"] else "UNCONFIRMED"
        present = "present" if check["registered_in_sqlite"] else "missing"
        lines.append(
            f"  - {check['name']}/{check['arity']}: sqlite={present}, "
            f"state={status}, impl={check['expected_impl_id']}, "
            f"roles={','.join(check['approved_for'])}"
        )
    return lines


def render_report(result: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("FUNCTION GATE - ORDINARY APPROVAL REPORT")
    lines.append("=" * 60)
    lines.append("")
    lines.append("1. Registration reconciliation (ledger vs SQLite function_list)")
    lines.extend(_checks_table(result["registration_checks_before"]))
    lines.append("")
    lines.append("2. Controlled report scenarios")
    for scenario in result["scenarios"]:
        lines.append(f"  [{scenario['title']}]")
        outcome = scenario["outcome"]
        if outcome["allowed"]:
            lines.extend(_table(outcome["rows"]))
        else:
            denial = outcome["denial"]
            lines.append(f"  DENIED -> {denial['code']}: {denial['message']}")
        lines.append("")

    lines.append("3. Which implementation each account actually executed")
    for entry in result["executed_before_replacement"]:
        lines.append(
            f"  - role={entry['role']} ran {entry['name']}/{entry['arity']} "
            f"via impl_id={entry['impl_id']} args={entry['args']}"
        )
    lines.append("")

    lines.append("4. Explicit implementation replacement record")
    replacement = result["replacement"]
    lines.append(
        f"  - {replacement['name']}/{replacement['arity']}: "
        f"{replacement['previous_impl_id']} -> {replacement['new_impl_id']} "
        f"({replacement['reason']}), reapproved={replacement['reapproved']}"
    )
    lines.append("")
    lines.append("  Reconciliation immediately after the unconfirmed swap:")
    lines.extend(_checks_table(result["registration_checks_after_replacement"]))
    lines.append("")
    lines.append("  Identifiable denials while the replacement is unconfirmed:")
    for scenario in result["denied_after_swap"]:
        denial = scenario["outcome"]["denial"]
        lines.append(f"  - {scenario['title']}: {denial['code']}")
    lines.append("")

    lines.append("5. Controlled re-approval")
    reapproval = result["reapproval"]
    lines.append(
        f"  - {reapproval['name']}/{reapproval['arity']} reapproved="
        f"{reapproval['reapproved']} on impl {reapproval['new_impl_id']}"
    )
    restored_rows = result["restored_scenario"]["outcome"]["rows"]
    lines.extend(_table(restored_rows))
    lines.append("")

    lines.append("6. Append-only replacement ledger")
    for record in result["replacement_ledger"]:
        lines.append(
            f"  - {record['name']}/{record['arity']}: "
            f"{record['previous_impl_id']} -> {record['new_impl_id']}, "
            f"reapproved={record['reapproved']}"
        )
    lines.append("")

    lines.append("7. Recognizable denial codes")
    for code in DENY_CODES:
        lines.append(f"  - {code}")
    lines.append("")
    return "\n".join(lines)
