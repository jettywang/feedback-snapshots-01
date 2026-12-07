from __future__ import annotations

from dataclasses import asdict
from typing import Any

from .functions import tax_v2
from .gateway import FunctionGateway, QueryOutcome
from .ledger import AUDITOR, RESTRICTED, ApprovalLedger

APPROVED_REPORT_SQL = "SELECT id, gross, tax(gross) AS levy FROM sales ORDER BY id"
AUDIT_REPORT_SQL = (
    "SELECT id, gross, tax(gross) AS levy, tax(gross, 0.07) AS reviewed "
    "FROM sales ORDER BY id"
)
WRONG_ARITY_SQL = "SELECT tax(gross, 0.2) AS reviewed FROM sales ORDER BY id"
UNKNOWN_FUNCTION_SQL = "SELECT nonexistent(gross) FROM sales"


def _outcome_dict(outcome: QueryOutcome) -> dict[str, Any]:
    return {
        "allowed": outcome.allowed,
        "role": outcome.role,
        "sql": outcome.sql,
        "rows": list(outcome.rows),
        "denial": outcome.denial,
    }


def run_workflow(gateway: FunctionGateway, ledger: ApprovalLedger) -> dict[str, Any]:
    """Execute the full controlled workflow and return structured evidence."""
    before_checks = [asdict(item) for item in gateway.verify_registrations()]

    scenarios: list[dict[str, Any]] = []

    # 1. Both accounts run the originally approved one-argument report.
    scenarios.append(
        {
            "title": "restricted account runs the approved report",
            "outcome": _outcome_dict(gateway.evaluate(APPROVED_REPORT_SQL, RESTRICTED)),
        }
    )
    scenarios.append(
        {
            "title": "auditor account runs the approved report",
            "outcome": _outcome_dict(gateway.evaluate(APPROVED_REPORT_SQL, AUDITOR)),
        }
    )

    # 2. The same name at another arity: auditor approved, restricted denied.
    scenarios.append(
        {
            "title": "auditor account calls the same-name two-argument audit function",
            "outcome": _outcome_dict(gateway.evaluate(AUDIT_REPORT_SQL, AUDITOR)),
        }
    )
    scenarios.append(
        {
            "title": "restricted account attempts the unapproved two-argument arity",
            "outcome": _outcome_dict(gateway.evaluate(WRONG_ARITY_SQL, RESTRICTED)),
        }
    )

    # 3. A function the ledger never registered produces an identifiable denial.
    scenarios.append(
        {
            "title": "restricted account attempts an unregistered function",
            "outcome": _outcome_dict(gateway.evaluate(UNKNOWN_FUNCTION_SQL, RESTRICTED)),
        }
    )

    executed_before = list(gateway.execution_log)

    # 4. An explicit, unconfirmed implementation replacement.
    replacement = ledger.replace_implementation(
        name="tax",
        arity=1,
        new_impl_id="tax_v2",
        new_function=tax_v2,
        reason="apply minimum-charge floor",
    )
    after_replacement_checks = [asdict(item) for item in gateway.verify_registrations()]

    # 5. Without re-approval both accounts must be denied with a clear code.
    denied_after_swap = [
        {
            "title": "restricted account blocked by unconfirmed replacement",
            "outcome": _outcome_dict(gateway.evaluate(APPROVED_REPORT_SQL, RESTRICTED)),
        },
        {
            "title": "auditor account blocked by unconfirmed replacement",
            "outcome": _outcome_dict(gateway.evaluate(APPROVED_REPORT_SQL, AUDITOR)),
        },
    ]

    # 6. Controlled re-approval restores the report and records the decision.
    reapproval = ledger.approve_implementation("tax", 1)
    restored = {
        "title": "restricted account report restored after explicit re-approval",
        "outcome": _outcome_dict(gateway.evaluate(APPROVED_REPORT_SQL, RESTRICTED)),
    }
    after_reapproval_checks = [asdict(item) for item in gateway.verify_registrations()]

    return {
        "registration_checks_before": before_checks,
        "scenarios": scenarios,
        "executed_before_replacement": executed_before,
        "replacement": asdict(replacement),
        "registration_checks_after_replacement": after_replacement_checks,
        "denied_after_swap": denied_after_swap,
        "reapproval": asdict(reapproval),
        "restored_scenario": restored,
        "registration_checks_after_reapproval": after_reapproval_checks,
        "execution_log": list(gateway.execution_log),
        "replacement_ledger": [asdict(item) for item in ledger.replacements()],
    }
