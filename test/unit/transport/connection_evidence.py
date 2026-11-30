"""Print the local connection-stage fault matrix without live devices.

Run from the repository root:

    .venv/bin/python -m test.unit.transport.connection_evidence
"""

from test.unit.transport import test_diagnostics as t


SCENARIOS = [
    (t.TestConnectionTraceTLS,
     'test_tls_preflight_failure_has_no_confirmed_stage'),
    (t.TestConnectionTraceTLS,
     'test_tls_bad_certificate_pair_is_remote_verification'),
    (t.TestConnectionTraceTLS,
     'test_tls_connect_failure_is_transport_established'),
    (t.TestConnectionTraceTLS,
     'test_tls_handshake_failure_is_remote_verification'),
    (t.TestConnectionTraceTLS,
     'test_tls_capability_timeout_records_established_transport'),
    (t.TestConnectionTraceTLS,
     'test_tls_capabilities_acquired_control_session'),
    (t.TestConnectionTraceSSH,
     'test_ssh_preflight_failure'),
    (t.TestConnectionTraceSSH,
     'test_ssh_unknown_host_key_is_remote_verification'),
    (t.TestConnectionTraceSSH,
     'test_ssh_auth_failure_is_transport_established'),
    (t.TestConnectionTraceSSH,
     'test_ssh_capability_timeout'),
    (t.TestConnectionTraceSSH,
     'test_ssh_capabilities_acquired_control_session'),
]


def run_scenario(case_class, method_name):
    case = case_class(method_name)
    case.setUp()
    try:
        method = getattr(case, method_name)
        method()
    finally:
        case.tearDown()
    return case


def _trace_from_case(case):
    return getattr(case, 'trace', None)


def main():
    header = ("#", "scenario", "last_confirmed", "failed_stage", "outcome")
    widths = (4, 58, 22, 22, 8)
    print(" ".join(text.ljust(width) for text, width in zip(header, widths)))
    for index, (case_class, method_name) in enumerate(SCENARIOS, 1):
        case = run_scenario(case_class, method_name)
        trace = _trace_from_case(case)
        row = (str(index), method_name.replace('test_', ''),
               (trace.last_confirmed or "none") if trace else "n/a",
               (trace.failed_stage or "none") if trace else "n/a",
               "success" if trace and trace.succeeded else "failure")
        print(" ".join(text.ljust(width) for text, width in zip(row, widths)))


if __name__ == '__main__':
    main()
