import os

import pytest

from function_gate_demo import (
    AUDITOR,
    RESTRICTED,
    ApprovalLedger,
    FunctionGateError,
    UnconfirmedArity,
    UnconfirmedImplementation,
    UnregisteredFunction,
    build_gateway,
    build_ledger,
    find_function_calls,
    open_temp_database,
    render_report,
    run_workflow,
)
from function_gate_demo.demo_setup import apply_unconfirmed_replacement
from function_gate_demo.functions import normalize_v1, tax_two_arg, tax_v1, tax_v2


@pytest.fixture
def gateway():
    conn, _path = open_temp_database()
    ledger = build_ledger()
    gw = build_gateway(conn, ledger)
    yield gw, ledger
    conn.close()
    os.unlink(_path)


APPROVED_SQL = "SELECT id, gross, tax(gross) AS levy FROM sales ORDER BY id"
AUDIT_SQL = (
    "SELECT id, tax(gross, 0.07) AS reviewed FROM sales ORDER BY id"
)


def test_demo_functions_are_pure_and_side_effect_free():
    assert tax_v1(5.0) == 0.5
    assert tax_v2(5.0) == 1.0
    assert tax_two_arg(250.0, 0.07) == 17.5
    assert normalize_v1("  hi  ") == "hi"
    # Repeated calls return identical results and do not mutate arguments.
    amount = 100.0
    assert tax_v1(amount) == tax_v1(amount) == 10.0
    assert amount == 100.0


def test_parser_counts_arity_and_ignores_strings_and_nesting():
    calls = find_function_calls(
        "select tax(gross), tax(gross, r), upper('tax(x)') from t "
        "where tax(a, b, c) > no_args()"
    )
    assert [(c.name, c.arity) for c in calls] == [
        ("tax", 1),
        ("tax", 2),
        ("upper", 1),
        ("tax", 3),
        ("no_args", 0),
    ]


def test_verify_registrations_reconciles_ledger_with_sqlite(gateway):
    gw, _ledger = gateway
    checks = gw.verify_registrations()
    assert { (c.name, c.arity) for c in checks } == {
        ("tax", 1),
        ("tax", 2),
        ("normalize", 1),
    }
    assert all(c.registered_in_sqlite for c in checks)
    assert all(c.confirmed for c in checks)
    assert not any(c.discrepancy for c in checks)


def test_same_name_two_arities_coexist_and_resolve_separately(gateway):
    gw, _ledger = gateway
    rows = gw.run_query(
        "SELECT tax(200.0) AS one, tax(200.0, 0.05) AS two", AUDITOR
    )[0]
    assert rows["one"] == 20.0
    assert rows["two"] == 10.0


def test_restricted_runs_originally_approved_query(gateway):
    gw, _ledger = gateway
    rows = gw.run_query(APPROVED_SQL, RESTRICTED)
    assert [row["levy"] for row in rows] == [25.0, 0.5, 12.0]


def test_auditor_uses_same_name_other_arity_audit_function(gateway):
    gw, _ledger = gateway
    rows = gw.run_query(AUDIT_SQL, AUDITOR)
    assert [row["reviewed"] for row in rows] == [17.5, 0.35, 8.4]


def test_restricted_denied_other_arity_with_identifiable_code(gateway):
    gw, _ledger = gateway
    with pytest.raises(UnconfirmedArity) as exc:
        gw.run_query(AUDIT_SQL, RESTRICTED)
    assert exc.value.code == "UNCONFIRMED_ARITY"
    outcome = gw.evaluate(AUDIT_SQL, RESTRICTED)
    assert outcome.allowed is False
    assert outcome.denial["code"] == "UNCONFIRMED_ARITY"


def test_unregistered_function_is_recognizable(gateway):
    gw, _ledger = gateway
    with pytest.raises(UnregisteredFunction) as exc:
        gw.run_query("SELECT nonexistent(gross) FROM sales", RESTRICTED)
    assert exc.value.code == "UNREGISTERED_FUNCTION"
    outcome = gw.evaluate("SELECT nonexistent(gross) FROM sales", AUDITOR)
    assert outcome.denial["code"] == "UNREGISTERED_FUNCTION"


def test_execution_log_records_the_impl_each_role_ran(gateway):
    gw, _ledger = gateway
    gw.run_query(APPROVED_SQL, RESTRICTED)
    gw.run_query(APPROVED_SQL, AUDITOR)
    gw.run_query(AUDIT_SQL, AUDITOR)
    assert set(gw.executed_impl_ids(RESTRICTED)) == {"tax_v1"}
    assert set(gw.executed_impl_ids(AUDITOR)) == {"tax_v1", "tax_two_arg_v1"}
    for entry in gw.execution_log:
        assert entry["role"] in (RESTRICTED, AUDITOR)
        assert entry["impl_id"].startswith(("tax", "normalize"))


def test_explicit_unconfirmed_replacement_blocks_both_accounts(gateway):
    gw, ledger = gateway
    record = apply_unconfirmed_replacement(ledger)
    assert record.previous_impl_id == "tax_v1"
    assert record.new_impl_id == "tax_v2"
    assert record.reapproved is False
    check = next(c for c in gw.verify_registrations() if (c.name, c.arity) == ("tax", 1))
    assert check.confirmed is False
    assert check.discrepancy is True
    for role in (RESTRICTED, AUDITOR):
        with pytest.raises(UnconfirmedImplementation) as exc:
            gw.run_query(APPROVED_SQL, role)
        assert exc.value.code == "UNCONFIRMED_IMPLEMENTATION"
        assert exc.value.detail["live_impl_id"] == "tax_v2"
        assert exc.value.detail["approved_impl_id"] == "tax_v1"


def test_reapproval_restores_report_and_runs_new_impl(gateway):
    gw, ledger = gateway
    apply_unconfirmed_replacement(ledger)
    ledger.approve_implementation("tax", 1)
    rows = gw.run_query(APPROVED_SQL, RESTRICTED)
    # v2 minimum floor changes only the small row.
    assert [row["levy"] for row in rows] == [25.0, 1.0, 12.0]
    assert set(gw.executed_impl_ids(RESTRICTED)) == {"tax_v2"}
    assert all(c.confirmed for c in gw.verify_registrations())


def test_approving_an_already_confirmed_function_raises(gateway):
    gw, ledger = gateway
    with pytest.raises(UnconfirmedImplementation):
        ledger.approve_implementation("tax", 1)


def test_replacement_ledger_is_append_only(gateway):
    _gw, ledger = gateway
    apply_unconfirmed_replacement(ledger)
    ledger.approve_implementation("tax", 1)
    records = ledger.replacements()
    assert len(records) == 1
    assert records[0].reapproved is True
    assert (records[0].previous_impl_id, records[0].new_impl_id) == (
        "tax_v1",
        "tax_v2",
    )


def test_all_gate_errors_share_a_base_and_identifiable_result():
    for error_cls in (
        UnregisteredFunction,
        UnconfirmedArity,
        UnconfirmedImplementation,
    ):
        assert issubclass(error_cls, FunctionGateError)
        payload = error_cls("x", name="tax", arity=1).identifiable_result
        assert payload["code"] == error_cls.code
        assert payload["detail"]["name"] == "tax"


def test_temp_database_is_local_and_cleaned_up(gateway):
    _gw, _ledger = gateway
    # A file-backed temp db must live inside the OS temp area, not the repo.
    import tempfile

    conn, path = open_temp_database()
    try:
        assert os.path.realpath(path).startswith(os.path.realpath(tempfile.gettempdir()))
        assert os.path.exists(path)
    finally:
        conn.close()
        os.unlink(path)
    assert not os.path.exists(path)


def test_full_workflow_report_is_rendered(gateway):
    gw, ledger = gateway
    result = run_workflow(gw, ledger)
    text = render_report(result)
    assert "FUNCTION GATE - ORDINARY APPROVAL REPORT" in text
    assert "UNCONFIRMED_ARITY" in text
    assert "UNREGISTERED_FUNCTION" in text
    assert "UNCONFIRMED_IMPLEMENTATION" in text
    assert "tax_v1 -> tax_v2" in text
    # Both roles are represented in the execution evidence.
    roles = {entry["role"] for entry in result["execution_log"]}
    assert roles == {RESTRICTED, AUDITOR}
