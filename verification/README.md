# Signal receiver restoration — verification evidence

Task: a scheduling host already owns a maintenance signal handler
(`loop.add_signal_handler` on asyncio). A short-lived AnyIO guard service opens
`anyio.open_signal_receiver` and temporarily takes over the signal. This directory
holds the side-by-side record of **who is registered as the current receiver** and
**where the real control events are delivered** through the lifecycle.

## Re-run

```sh
.venv/bin/python tests/signal_restore_audit.py
# or, via the repository test suite:
.venv/bin/python -m pytest tests/test_signals.py -q -o addopts=
```

The audit exits non-zero if any check fails and rewrites the two report files below.
Real-signal scenarios run in isolated child processes (`os.kill(pid, SIGUSR1)`); the
partial-initialization and unsupported-backend cases use an in-memory registration
double that drives the real `anyio._backends._asyncio._SignalReceiver`.

## Files

- `signal-restore-report.md` / `signal-restore-report.json` — current (fixed) run:
  24/24 checks. Each scenario timeline places the registration snapshot
  (`loop._signal_handlers` callback/args and `signal.getsignal`) next to the actual
  delivery log.
- `signal-restore-report.before-fix.md` / `.json` — baseline run against the original
  code: the three asyncio lifecycle children are killed by SIGUSR1 after scope exit
  (handler reset to `SIG_DFL`), and partial-init failure leaves
  `_SignalReceiver._deliver` registered for the signal that was taken over.

## Findings (who handles the maintenance signal)

- While the receiver scope is open: the AnyIO receiver is the registered recipient and
  receives the control event.
- After normal inner exit, after an early service return, and after a restart cycle:
  the host's original `loop.add_signal_handler` registration is reinstalled (callback
  and arguments) on asyncio; the next real SIGUSR1 is delivered to the host.
- After partial initialization failure (`__enter__` raises mid-registration): the
  signals already registered are rolled back to their previous registrations inside
  `__enter__` (whose `__exit__` is not invoked), so the host path is restored.
- On Trio the underlying `trio.open_signal_receiver` already saves and restores the
  previous raw `signal.signal` handler; the `trio_host` scenario verifies this.
- A registry/backend double without a prior-registration snapshot/restore contract
  reproduces the original loss (post-exit replay has no handler); the capability
  matrix in the report records this unsupported mode and the Windows skip conclusion,
  both re-checkable by re-running the audit.
