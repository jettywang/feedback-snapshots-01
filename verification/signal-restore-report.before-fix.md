# Signal receiver restoration audit

- Generated: `2026-12-04T01:27:09+0800`  
- Interpreter: `3.12.11` on `macOS-26.5.2-arm64-arm-64bit`  
- AnyIO: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261204-0000/jobs/58387/workspace/src/anyio/__init__.py`  
- Overall result: **FAIL** (8/13 checks)

## Who handles the maintenance signal?

- While the AnyIO guard receiver is open, the receiver's registration is the current recipient and the control event is delivered to it.
- After the receiver scope closes normally, after an early service exit, after a restart cycle, and after rollback from partial initialization failure, the host's original registration is the current recipient again and the next control event is delivered to the host.
- A backend/registry without a prior-registration restore contract cannot provide this guarantee; the last matrix row reproduces that loss with a test double.

## Backend capability matrix (re-checkable)

| Backend | Registration mechanism | Restore mode | Supported | Evidence |
| --- | --- | --- | --- | --- |
| asyncio (real event loop, POSIX) | loop.add_signal_handler -> loop._signal_handlers | restore the host's exact loop registration (callback + args) | no | normal_exit, early_exit, restart, partial_failure |
| trio (real, POSIX) | trio.open_signal_receiver -> signal.signal | trio saves and restores the previous Python signal handler | yes | trio_host |
| Windows | native signal delivery unavailable for this API | not applicable: tests/test_signals.py skips on win32 | yes | platform probe (sys.platform) |
| minimal registration double (no restore contract) | single-slot replacement registry | none: previous registration is discarded on takeover/removal | no | backend_matrix_unsupported_double |

## Scenario: `normal_exit` — FAIL

| Check | Result | Detail |
| --- | --- | --- |
| isolated_child_process | FAILED | child exited with returncode=-30 (negative means killed by signal 30); output tail:  |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |

## Scenario: `early_exit` — FAIL

| Check | Result | Detail |
| --- | --- | --- |
| isolated_child_process | FAILED | child exited with returncode=-30 (negative means killed by signal 30); output tail:  |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |

## Scenario: `restart` — FAIL

| Check | Result | Detail |
| --- | --- | --- |
| isolated_child_process | FAILED | child exited with returncode=-30 (negative means killed by signal 30); output tail:  |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |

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
| 3 | trio_guard_active |  | **receiver** <- SIGUSR1 (pid 63158) |
| 4 | trio_receiver_exited | loop=-; os=__main__.child_trio_host.<locals>.host_raw_handler |  |
| 5 | trio_host_path_after_exit |  | **host** <- SIGUSR1 (pid 63158) |

## Scenario: `partial_failure` — FAIL

| Check | Result | Detail |
| --- | --- | --- |
| partial_failure_propagates | ok | RuntimeError: registration double: refusing add_signal_handler for signal 31 |
| no_receiver_registration_survives_partial_failure | ok | receiver._deliver still registered for signals [] |
| host_registrations_restored_after_partial_failure | FAILED | [{"signal": 30, "registration": {"handle_type": "DoubleHandle", "callback": "anyio._backends._asyncio._SignalReceiver._deliver", "args": [30], "cancelled": false}}, {"signal": 31, "registration": {"handle_type": "Doub... |
| host_receives_replayed_events_after_rollback | FAILED | host delivery log=['SIGUSR2'] |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |
| 1 | host_preexisting | `{"registry": [{"signal": 30, "registration": {"handle_type": "DoubleHandle", "callback": "__main__._partial_failure_async.<locals>.host_first", "args": [], "cancelled": false}}, {"signal": 31, "registration": {"handle_type": "DoubleHandle", "callback": "__main__._partial_failure_async.<locals>.host_second", "args": [], "cancelled": false}}]}` |  |
| 2 | after_failed_enter | `{"calls": [{"op": "add", "signal": 30, "callback": "__main__._partial_failure_async.<locals>.host_first", "args": []}, {"op": "add", "signal": 31, "callback": "__main__._partial_failure_async.<locals>.host_second", "args": []}, {"op": "add", "signal": 30, "callback": "anyio._backends._asyncio._SignalReceiver._deliver", "args": [30]}, {"op": "add", "signal": 31, "callback": "anyio._backends._asyncio._SignalReceiver._deliver", "args": [31]}], "registry": [{"signal": 30, "registration": {"handle_type": "DoubleHandle", "callback": "anyio._backends._asyncio._SignalReceiver._deliver", "args": [30], "cancelled": false}}, {"signal": 31, "registration": {"handle_type": "DoubleHandle", "callback": "__main__._partial_failure_async.<locals>.host_second", "args": [], "cancelled": false}}]}` |  |
| 3 | after_partial_failure_rollback |  | **host** <- SIGUSR1 (pid 63153) |
| 4 | after_partial_failure_rollback |  | **host** <- SIGUSR2 (pid 63153) |

## Scenario: `backend_matrix_unsupported_double` — PASS

| Check | Result | Detail |
| --- | --- | --- |
| unsupported_backend_receiver_takes_over | ok | dispatch reached __main__.LegacyTakeoverReceiver._deliver; receiver log=[30] |
| unsupported_mode_has_no_host_restore | ok | post-exit dispatch=no_registered_handler; host calls=[] |
| capability_conclusion_recorded | ok | this registry double has no prior-handler snapshot/restore contract; the loss is reproducible by re-running this audit |

| # | Phase | Current receiver registration record | Actual control-event delivery |
| --- | --- | --- | --- |
| 1 | host_registered_on_unsupported_registry | `{"current_callback": "__main__.run_unsupported_backend_scenario.<locals>.host_maintenance"}` |  |
| 2 | legacy_takeover_active |  | **receiver** <- SIGUSR1 (pid 63153) |
| 3 | legacy_receiver_exited | `{"current_registry": {}}` |  |
| 4 | post_exit_replay_attempt |  | **host** <- SIGUSR1 (pid 63153) |

## Reproduce

```sh
.venv/bin/python tests/signal_restore_audit.py
```

The machine-readable side-by-side record is `verification/signal-restore-report.json`.
