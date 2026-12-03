# Signal receiver restoration audit

- Generated: `2026-12-04T01:48:42+0800`
- Interpreter: `3.12.11` on `macOS-26.5.2-arm64-arm-64bit`
- AnyIO: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261204-0000/jobs/58387/workspace/src/anyio/__init__.py`
- Overall result: **PASS** (24/24 checks)

## Who handles the maintenance signal?

- While the AnyIO guard receiver is open, the receiver's registration is the current recipient and the control event is delivered to it.
- After the receiver scope closes normally, after an early service exit, after a restart cycle, and after rollback from partial initialization failure, the host's original registration is the current recipient again and the next control event is delivered to the host.
- A backend/registry without a prior-registration restore contract cannot provide this guarantee; the last matrix row reproduces that loss with a test double.

## Backend capability matrix (re-checkable)

| Backend | Registration mechanism | Restore mode | Supported | Evidence |
| --- | --- | --- | --- | --- |
| asyncio (real event loop, POSIX) | loop.add_signal_handler -> loop._signal_handlers | restore the host's exact loop registration (callback + args) | yes | normal_exit, early_exit, restart, partial_failure |
| trio (real, POSIX) | trio.open_signal_receiver -> signal.signal | trio saves and restores the previous Python signal handler | yes | trio_host |
| Windows (stdlib signal path) | loop.add_signal_handler is unavailable; the signal tests skip on win32 | not applicable: open_signal_receiver is unsupported there | no | tests/test_signals.py win32 skipif, sys.platform probe |
| minimal registration double (no restore contract) | single-slot replacement registry | none: previous registration is discarded on takeover/removal | no | backend_matrix_unsupported_double |

## Scenario: `normal_exit` — PASS

| Check | Result | Detail |
| --- | --- | --- |
| receiver_received_control_event | ok | receiver yielded <Signals.SIGUSR1: 30> |
| host_receives_control_after_normal_exit | ok | the host loop handler must be invoked for the next maintenance event |
| registration_record_restored_to_host | ok | {"signal": "SIGUSR1", "signal_number": 30, "loop_registry": {"handle_type": "Handle", "callback": "__main__.host_maintenance_factory.<locals>.host_maintenance", "args": [], "cancelled": false}, "os_handler": "asyncio.... |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |
| 1 | host_registered | loop=__main__.host_maintenance_factory.<locals>.host_maintenance; os=asyncio.unix_events._sighandler_noop |  |
| 2 | receiver_entered | loop=anyio._backends._asyncio._SignalReceiver._deliver; os=asyncio.unix_events._sighandler_noop |  |
| 3 | guard_service_active |  | **receiver** <- SIGUSR1 (pid 73734) |
| 4 | receiver_while_active | loop=anyio._backends._asyncio._SignalReceiver._deliver; os=asyncio.unix_events._sighandler_noop |  |
| 5 | receiver_exited | loop=__main__.host_maintenance_factory.<locals>.host_maintenance; os=asyncio.unix_events._sighandler_noop |  |
| 6 | host_path_after_normal_exit |  | **host** <- SIGUSR1 (pid 73734) |
| 7 | cleanup | loop=-; os=SIG_DFL |  |

## Scenario: `early_exit` — PASS

| Check | Result | Detail |
| --- | --- | --- |
| early_guard_received_event | ok | receiver yielded <Signals.SIGUSR1: 30> |
| host_receives_control_after_early_exit | ok | early service retirement must hand the maintenance path back |
| registration_record_restored_after_early_exit | ok | {"signal": "SIGUSR1", "signal_number": 30, "loop_registry": {"handle_type": "Handle", "callback": "__main__.host_maintenance_factory.<locals>.host_maintenance", "args": [], "cancelled": false}, "os_handler": "asyncio.... |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |
| 1 | host_registered | loop=__main__.host_maintenance_factory.<locals>.host_maintenance; os=asyncio.unix_events._sighandler_noop |  |
| 2 | guard_receiver_entered | loop=anyio._backends._asyncio._SignalReceiver._deliver; os=asyncio.unix_events._sighandler_noop |  |
| 3 | guard_service_running |  | **receiver** <- SIGUSR1 (pid 73735) |
| 4 | after_guard_early_exit | loop=__main__.host_maintenance_factory.<locals>.host_maintenance; os=asyncio.unix_events._sighandler_noop |  |
| 5 | host_path_after_early_exit |  | **host** <- SIGUSR1 (pid 73735) |
| 6 | cleanup | loop=-; os=SIG_DFL |  |

## Scenario: `restart` — PASS

| Check | Result | Detail |
| --- | --- | --- |
| cycle1_receiver_got_event | ok | receiver yielded <Signals.SIGUSR1: 30> |
| cycle1_host_got_replay_event | ok | host must receive the control event after restart cycle 1 |
| cycle1_host_registration_restored | ok | {"signal": "SIGUSR1", "signal_number": 30, "loop_registry": {"handle_type": "Handle", "callback": "__main__.host_maintenance_factory.<locals>.host_maintenance", "args": [], "cancelled": false}, "os_handler": "asyncio.... |
| cycle2_receiver_got_event | ok | receiver yielded <Signals.SIGUSR1: 30> |
| cycle2_host_got_replay_event | ok | host must receive the control event after restart cycle 2 |
| cycle2_host_registration_restored | ok | {"signal": "SIGUSR1", "signal_number": 30, "loop_registry": {"handle_type": "Handle", "callback": "__main__.host_maintenance_factory.<locals>.host_maintenance", "args": [], "cancelled": false}, "os_handler": "asyncio.... |
| host_received_both_replay_events | ok | host deliveries=2 |
| both_receiver_generations_received_events | ok | receiver deliveries=2 |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |
| 1 | host_registered | loop=__main__.host_maintenance_factory.<locals>.host_maintenance; os=asyncio.unix_events._sighandler_noop |  |
| 2 | cycle1_receiver_entered | loop=anyio._backends._asyncio._SignalReceiver._deliver; os=asyncio.unix_events._sighandler_noop |  |
| 3 | cycle1_guard_active |  | **receiver** <- SIGUSR1 (pid 73736) |
| 4 | cycle1_receiver_exited | loop=__main__.host_maintenance_factory.<locals>.host_maintenance; os=asyncio.unix_events._sighandler_noop |  |
| 5 | host_path_after_restart |  | **host** <- SIGUSR1 (pid 73736) |
| 6 | cycle2_receiver_entered | loop=anyio._backends._asyncio._SignalReceiver._deliver; os=asyncio.unix_events._sighandler_noop |  |
| 7 | cycle2_guard_active |  | **receiver** <- SIGUSR1 (pid 73736) |
| 8 | cycle2_receiver_exited | loop=__main__.host_maintenance_factory.<locals>.host_maintenance; os=asyncio.unix_events._sighandler_noop |  |
| 9 | host_path_after_restart |  | **host** <- SIGUSR1 (pid 73736) |
| 10 | cleanup | loop=-; os=SIG_DFL |  |

## Scenario: `trio_host` — PASS

| Check | Result | Detail |
| --- | --- | --- |
| trio_receiver_got_event | ok | trio receiver yielded <Signals.SIGUSR1: 30> |
| trio_restored_host_raw_handler | ok | __main__.child_trio_host.<locals>.host_raw_handler |
| trio_host_receives_control_after_exit | ok | host raw handler calls=1 |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |
| 1 | host_raw_registered | loop=-; os=__main__.child_trio_host.<locals>.host_raw_handler |  |
| 2 | trio_receiver_entered | loop=-; os=trio._signals.open_signal_receiver.<locals>.handler |  |
| 3 | trio_guard_active |  | **receiver** <- SIGUSR1 (pid 73737) |
| 4 | trio_receiver_exited | loop=-; os=__main__.child_trio_host.<locals>.host_raw_handler |  |
| 5 | trio_host_path_after_exit |  | **host** <- SIGUSR1 (pid 73737) |

## Scenario: `partial_failure` — PASS

| Check | Result | Detail |
| --- | --- | --- |
| partial_failure_propagates | ok | RuntimeError: registration double: refusing add_signal_handler for signal 31 |
| no_receiver_registration_survives_partial_failure | ok | receiver._deliver still registered for signals [] |
| host_registrations_restored_after_partial_failure | ok | [{"signal": 30, "registration": {"handle_type": "DoubleHandle", "callback": "tests.signal_restore_audit._partial_failure_async.<locals>.host_first", "args": [], "cancelled": false}}, {"signal": 31, "registration": {"h... |
| host_receives_replayed_events_after_rollback | ok | host delivery log=['SIGUSR1', 'SIGUSR2'] |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |
| 1 | host_preexisting | `{"registry": [{"signal": 30, "registration": {"handle_type": "DoubleHandle", "callback": "tests.signal_restore_audit._partial_failure_async.<locals>.host_first", "args": [], "cancelled": false}}, {"signal": 31, "registration": {"handle_type": "DoubleHandle", "callback": "tests.signal_restore_audit._partial_failure_async.<locals>.host_second", "args": [], "cancelled": false}}]}` |  |
| 2 | after_failed_enter | `{"calls": [{"op": "add", "signal": 30, "callback": "tests.signal_restore_audit._partial_failure_async.<locals>.host_first", "args": []}, {"op": "add", "signal": 31, "callback": "tests.signal_restore_audit._partial_failure_async.<locals>.host_second", "args": []}, {"op": "add", "signal": 30, "callback": "anyio._backends._asyncio._SignalReceiver._deliver", "args": [30]}, {"op": "add", "signal": 31, "callback": "anyio._backends._asyncio._SignalReceiver._deliver", "args": [31]}, {"op": "add", "signal": 30, "callback": "tests.signal_restore_audit._partial_failure_async.<locals>.host_first", "args": []}], "registry": [{"signal": 30, "registration": {"handle_type": "DoubleHandle", "callback": "tests.signal_restore_audit._partial_failure_async.<locals>.host_first", "args": [], "cancelled": false}}, {"signal": 31, "registration": {"handle_type": "DoubleHandle", "callback": "tests.signal_restore_audit._partial_failure_async.<locals>.host_second", "args": [], "cancelled": false}}]}` |  |
| 3 | after_partial_failure_rollback |  | **host** <- SIGUSR1 (pid 73732) |
| 4 | after_partial_failure_rollback |  | **host** <- SIGUSR2 (pid 73732) |

## Scenario: `backend_matrix_unsupported_double` — PASS

| Check | Result | Detail |
| --- | --- | --- |
| unsupported_backend_receiver_takes_over | ok | dispatch reached tests.signal_restore_audit.LegacyTakeoverReceiver._deliver; receiver log=[30] |
| unsupported_mode_has_no_host_restore | ok | post-exit dispatch=no_registered_handler; host calls=[] |
| capability_conclusion_recorded | ok | this registry double has no prior-handler snapshot/restore contract; the loss is reproducible by re-running this audit |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |
| 1 | host_registered_on_unsupported_registry | `{"current_callback": "tests.signal_restore_audit.run_unsupported_backend_scenario.<locals>.host_maintenance"}` |  |
| 2 | legacy_takeover_active |  | **receiver** <- SIGUSR1 (pid 73732) |
| 3 | legacy_receiver_exited | `{"current_registry": {}}` |  |
| 4 | post_exit_replay_attempt |  | **none** <- SIGUSR1 (pid 73732); dispatch=no_registered_handler |

## Reproduce

```sh
.venv/bin/python tests/signal_restore_audit.py
```

The machine-readable side-by-side record is `verification/signal-restore-report.json`.
