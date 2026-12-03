"""Re-runnable audit for restoring the host's signal registration.

A scheduling host already owns a maintenance signal registered through the
event loop (``loop.add_signal_handler``).  A short-lived AnyIO guard service
opens :func:`anyio.open_signal_receiver` and temporarily takes over the
signal.  This audit records, side by side,

* the current receiver's registration record (the loop's per-signal registry
  entry and the OS-level ``signal.getsignal`` disposition) at every phase,
  and
* the actual delivery of normal control events (``os.kill(pid, SIGUSR1)``)
  to whichever handler is registered at that moment.

Coverage:

* ``normal_exit``       - the inner receiver scope exits normally;
* ``early_exit``        - the enabled guard service returns early;
* ``restart``           - the receiver is started a second time;
* ``partial_failure``   - an in-memory registration double fails mid-enter;
* ``trio_host``         - the real Trio backend with a raw signal host;
* ``backend_matrix``    - capability probe, including a registry double that
                          cannot restore a previous registration.

Run from the repository root::

    .venv/bin/python tests/signal_restore_audit.py

The driver writes ``verification/signal-restore-report.json`` and
``verification/signal-restore-report.md`` and exits non-zero if any check
fails.  Individual scenarios can be run in an isolated process with
``--child <name> --out <path>``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import anyio
from anyio import open_signal_receiver, to_thread

REPO_ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = REPO_ROOT / "verification"
REPORT_JSON = REPORT_DIR / "signal-restore-report.json"
REPORT_MD = REPORT_DIR / "signal-restore-report.md"
CONTROL_SIGNAL = signal.SIGUSR1
CHILD_TIMEOUT_SECONDS = 45.0


def jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, signal.Signals):
        return value.name
    if isinstance(value, (tuple, list, set, frozenset)):
        return [jsonable(item) for item in value]
    return repr(value)


def callback_name(callback: Any) -> str:
    if callback is None:
        return "None"
    qualname = getattr(callback, "__qualname__", None) or getattr(
        callback, "__name__", repr(callback)
    )
    module = getattr(callback, "__module__", "")
    return f"{module}.{qualname}" if module and module != "builtins" else qualname


def describe_handle(handle: Any) -> dict[str, Any] | None:
    if handle is None:
        return None

    callback = getattr(handle, "_callback", None)
    args = getattr(handle, "_args", ())
    return {
        "handle_type": type(handle).__name__,
        "callback": callback_name(callback),
        "args": [jsonable(arg) for arg in args],
        "cancelled": bool(getattr(handle, "_cancelled", False)),
    }


def describe_os_handler(handler: Any) -> str:
    if handler == signal.SIG_DFL:
        return "SIG_DFL"
    if handler == signal.SIG_IGN:
        return "SIG_IGN"
    if handler is getattr(signal, "default_int_handler", None):
        return "signal.default_int_handler"
    return callback_name(handler)


def snapshot_registration(loop: Any, sig: signal.Signals | int) -> dict[str, Any]:
    signal_number = int(sig)
    signal_name = getattr(sig, "name", f"SIG({signal_number})")
    signal_handlers = getattr(loop, "_signal_handlers", None)
    handle = None
    if isinstance(signal_handlers, dict):
        handle = signal_handlers.get(sig, signal_handlers.get(signal_number))

    try:
        os_handler = signal.getsignal(signal_number)
    except (ValueError, OSError, RuntimeError) as exc:
        os_handler = f"<unavailable: {type(exc).__name__}: {exc}>"

    return {
        "signal": signal_name,
        "signal_number": signal_number,
        "loop_registry": describe_handle(handle),
        "os_handler": describe_os_handler(os_handler),
    }


class Recorder:
    """Collects the registration/delivery timeline for one scenario."""

    def __init__(self, scenario: str) -> None:
        self.scenario = scenario
        self.phase = "init"
        self.timeline: list[dict[str, Any]] = []
        self.checks: list[dict[str, Any]] = []
        self._seq = 0

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def record_registration(
        self, phase: str, loop: Any, sig: signal.Signals | int
    ) -> None:
        snapshot = snapshot_registration(loop, sig)
        self.timeline.append(
            {
                "seq": self._next_seq(),
                "kind": "registration",
                "phase": phase,
                "registration": snapshot,
            }
        )

    def record_delivery(self, who: str, signum: Any, phase: str | None = None) -> None:
        name = getattr(signum, "name", str(signum))
        self.timeline.append(
            {
                "seq": self._next_seq(),
                "kind": "delivery",
                "phase": phase or self.phase,
                "delivery": {
                    "who": who,
                    "signal": name,
                    "pid": os.getpid(),
                },
            }
        )

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})

    def result(self, **extra: Any) -> dict[str, Any]:
        ok = all(check["ok"] for check in self.checks)
        return {
            "scenario": self.scenario,
            "pid": os.getpid(),
            "ok": ok,
            "checks": self.checks,
            "timeline": self.timeline,
            **extra,
        }


async def send_control_event() -> None:
    """Send one normal maintenance control event to this process."""
    await to_thread.run_sync(os.kill, os.getpid(), CONTROL_SIGNAL)


async def wait_event(event: asyncio.Event, wait_timeout: float = 3.0) -> bool:
    try:
        await asyncio.wait_for(event.wait(), wait_timeout)
    except TimeoutError:
        return False
    return True


def host_maintenance_factory(
    recorder: Recorder, event: asyncio.Event, phase: str
) -> Any:
    def host_maintenance() -> None:
        recorder.record_delivery("host", CONTROL_SIGNAL, phase)
        event.set()

    return host_maintenance


async def child_normal_exit() -> dict[str, Any]:
    recorder = Recorder("normal_exit")
    loop = asyncio.get_running_loop()
    host_event = asyncio.Event()
    host_maintenance = host_maintenance_factory(
        recorder, host_event, "host_path_after_normal_exit"
    )
    loop.add_signal_handler(CONTROL_SIGNAL, host_maintenance)
    recorder.record_registration("host_registered", loop, CONTROL_SIGNAL)

    with open_signal_receiver(CONTROL_SIGNAL) as sigiter:
        recorder.record_registration("receiver_entered", loop, CONTROL_SIGNAL)
        recorder.phase = "guard_service_active"
        await send_control_event()
        try:
            received = await asyncio.wait_for(sigiter.__anext__(), 3.0)
        except Exception as exc:
            recorder.check("receiver_received_control_event", False, repr(exc))
        else:
            recorder.record_delivery("receiver", received, "guard_service_active")
            recorder.check(
                "receiver_received_control_event",
                received == CONTROL_SIGNAL,
                f"receiver yielded {received!r}",
            )
        recorder.record_registration("receiver_while_active", loop, CONTROL_SIGNAL)

    recorder.record_registration("receiver_exited", loop, CONTROL_SIGNAL)
    host_event.clear()
    recorder.phase = "host_path_after_normal_exit"
    await send_control_event()
    host_received = await wait_event(host_event)
    recorder.check(
        "host_receives_control_after_normal_exit",
        host_received,
        "the host loop handler must be invoked for the next maintenance event",
    )

    snapshot = snapshot_registration(loop, CONTROL_SIGNAL)
    callback = (snapshot["loop_registry"] or {}).get("callback", "")
    recorder.check(
        "registration_record_restored_to_host",
        callback.endswith("host_maintenance"),
        json.dumps(snapshot, ensure_ascii=False),
    )

    loop.remove_signal_handler(CONTROL_SIGNAL)
    recorder.record_registration("cleanup", loop, CONTROL_SIGNAL)
    return recorder.result()


async def child_early_exit() -> dict[str, Any]:
    recorder = Recorder("early_exit")
    loop = asyncio.get_running_loop()
    host_event = asyncio.Event()
    host_maintenance = host_maintenance_factory(
        recorder, host_event, "host_path_after_early_exit"
    )
    loop.add_signal_handler(CONTROL_SIGNAL, host_maintenance)
    recorder.record_registration("host_registered", loop, CONTROL_SIGNAL)

    async def guard_service() -> None:
        # The short-lived AnyIO guard service takes over, handles one control
        # event and then retires early: the receiver scope closes as the
        # service coroutine returns.
        with open_signal_receiver(CONTROL_SIGNAL) as sigiter:
            recorder.record_registration("guard_receiver_entered", loop, CONTROL_SIGNAL)
            recorder.phase = "guard_service_running"
            await send_control_event()
            try:
                received = await asyncio.wait_for(sigiter.__anext__(), 3.0)
            except Exception as exc:
                recorder.check("early_guard_received_event", False, repr(exc))
            else:
                recorder.record_delivery("receiver", received, "guard_service_running")
                recorder.check(
                    "early_guard_received_event",
                    received == CONTROL_SIGNAL,
                    f"receiver yielded {received!r}",
                )
            recorder.phase = "guard_early_return"
            return

    await guard_service()
    recorder.record_registration("after_guard_early_exit", loop, CONTROL_SIGNAL)

    host_event.clear()
    recorder.phase = "host_path_after_early_exit"
    await send_control_event()
    host_received = await wait_event(host_event)
    recorder.check(
        "host_receives_control_after_early_exit",
        host_received,
        "early service retirement must hand the maintenance path back",
    )

    snapshot = snapshot_registration(loop, CONTROL_SIGNAL)
    callback = (snapshot["loop_registry"] or {}).get("callback", "")
    recorder.check(
        "registration_record_restored_after_early_exit",
        callback.endswith("host_maintenance"),
        json.dumps(snapshot, ensure_ascii=False),
    )

    loop.remove_signal_handler(CONTROL_SIGNAL)
    recorder.record_registration("cleanup", loop, CONTROL_SIGNAL)
    return recorder.result()


async def child_restart() -> dict[str, Any]:
    recorder = Recorder("restart")
    loop = asyncio.get_running_loop()
    host_event = asyncio.Event()
    host_maintenance = host_maintenance_factory(
        recorder, host_event, "host_path_after_restart"
    )
    loop.add_signal_handler(CONTROL_SIGNAL, host_maintenance)
    recorder.record_registration("host_registered", loop, CONTROL_SIGNAL)

    for cycle in (1, 2):
        with open_signal_receiver(CONTROL_SIGNAL) as sigiter:
            recorder.record_registration(
                f"cycle{cycle}_receiver_entered", loop, CONTROL_SIGNAL
            )
            recorder.phase = f"cycle{cycle}_guard_active"
            await send_control_event()
            try:
                received = await asyncio.wait_for(sigiter.__anext__(), 3.0)
            except Exception as exc:
                recorder.check(f"cycle{cycle}_receiver_got_event", False, repr(exc))
            else:
                recorder.record_delivery(
                    "receiver", received, f"cycle{cycle}_guard_active"
                )
                recorder.check(
                    f"cycle{cycle}_receiver_got_event",
                    received == CONTROL_SIGNAL,
                    f"receiver yielded {received!r}",
                )

        recorder.record_registration(
            f"cycle{cycle}_receiver_exited", loop, CONTROL_SIGNAL
        )
        host_event.clear()
        recorder.phase = f"cycle{cycle}_host_after_close"
        await send_control_event()
        host_received = await wait_event(host_event)
        recorder.check(
            f"cycle{cycle}_host_got_replay_event",
            host_received,
            f"host must receive the control event after restart cycle {cycle}",
        )
        snapshot = snapshot_registration(loop, CONTROL_SIGNAL)
        callback = (snapshot["loop_registry"] or {}).get("callback", "")
        recorder.check(
            f"cycle{cycle}_host_registration_restored",
            callback.endswith("host_maintenance"),
            json.dumps(snapshot, ensure_ascii=False),
        )

    host_deliveries = [
        item
        for item in recorder.timeline
        if item["kind"] == "delivery" and item["delivery"]["who"] == "host"
    ]
    receiver_deliveries = [
        item
        for item in recorder.timeline
        if item["kind"] == "delivery" and item["delivery"]["who"] == "receiver"
    ]
    recorder.check(
        "host_received_both_replay_events",
        len(host_deliveries) == 2,
        f"host deliveries={len(host_deliveries)}",
    )
    recorder.check(
        "both_receiver_generations_received_events",
        len(receiver_deliveries) == 2,
        f"receiver deliveries={len(receiver_deliveries)}",
    )

    loop.remove_signal_handler(CONTROL_SIGNAL)
    recorder.record_registration("cleanup", loop, CONTROL_SIGNAL)
    return recorder.result()


async def child_trio_host() -> dict[str, Any]:
    import trio

    recorder = Recorder("trio_host")
    token = trio.lowlevel.current_trio_token()
    state: dict[str, Any] = {"event": trio.Event(), "host_calls": 0}
    original_handler = signal.getsignal(CONTROL_SIGNAL)

    def host_raw_handler(signum: int, frame: Any) -> None:
        state["host_calls"] += 1
        recorder.record_delivery(
            "host", signal.Signals(signum), "trio_host_path_after_exit"
        )
        token.run_sync_soon(state["event"].set)

    signal.signal(CONTROL_SIGNAL, host_raw_handler)
    recorder.record_registration("host_raw_registered", None, CONTROL_SIGNAL)

    try:
        with open_signal_receiver(CONTROL_SIGNAL) as sigiter:
            recorder.record_registration("trio_receiver_entered", None, CONTROL_SIGNAL)
            recorder.phase = "trio_guard_active"
            await send_control_event()
            try:
                with trio.fail_after(3.0):
                    received = await sigiter.__anext__()
            except Exception as exc:
                recorder.check("trio_receiver_got_event", False, repr(exc))
            else:
                recorder.record_delivery("receiver", received, "trio_guard_active")
                recorder.check(
                    "trio_receiver_got_event",
                    received == CONTROL_SIGNAL,
                    f"trio receiver yielded {received!r}",
                )

        recorder.record_registration("trio_receiver_exited", None, CONTROL_SIGNAL)
        restored_handler = signal.getsignal(CONTROL_SIGNAL)
        recorder.check(
            "trio_restored_host_raw_handler",
            restored_handler is host_raw_handler,
            describe_os_handler(restored_handler),
        )

        state["event"] = trio.Event()
        recorder.phase = "trio_host_path_after_exit"
        await send_control_event()
        try:
            with trio.fail_after(3.0):
                await state["event"].wait()
            host_received = True
        except trio.TimeoutError:
            host_received = False
        recorder.check(
            "trio_host_receives_control_after_exit",
            host_received and state["host_calls"] >= 1,
            f"host raw handler calls={state['host_calls']}",
        )
    finally:
        signal.signal(CONTROL_SIGNAL, original_handler)

    return recorder.result(backend="trio")


class DoubleHandle:
    """Duck-typed stand-in for ``asyncio.Handle`` stored in the loop registry."""

    def __init__(self, callback: Any, args: tuple[Any, ...]) -> None:
        self._callback = callback
        self._args = args
        self._cancelled = False


class RegistrationDouble:
    """In-memory stand-in for the asyncio per-loop signal registry.

    It records every registration operation and can refuse the second
    ``add_signal_handler`` call to model partial initialization failure.
    """

    def __init__(self) -> None:
        self._signal_handlers: dict[int, DoubleHandle] = {}
        self.calls: list[dict[str, Any]] = []
        self._armed = False
        self._adds_since_arm = 0

    def arm_partial_failure(self) -> None:
        """Fail the second ``add_signal_handler`` call after arming."""
        self._armed = True
        self._adds_since_arm = 0

    def add_signal_handler(self, sig: int, callback: Any, *args: Any) -> None:
        signal_number = int(sig)
        self.calls.append(
            {
                "op": "add",
                "signal": signal_number,
                "callback": callback_name(callback),
                "args": [jsonable(arg) for arg in args],
            }
        )
        if self._armed:
            self._adds_since_arm += 1
            if self._adds_since_arm == 2:
                raise RuntimeError(
                    f"registration double: refusing add_signal_handler for signal {signal_number}"
                )
        self._signal_handlers[signal_number] = DoubleHandle(callback, tuple(args))

    def remove_signal_handler(self, sig: int) -> None:
        signal_number = int(sig)
        self.calls.append({"op": "remove", "signal": signal_number})
        self._signal_handlers.pop(signal_number, None)

    def deliver(self, sig: int) -> None:
        handle = self._signal_handlers[int(sig)]
        handle._callback(*handle._args)

    def registry_snapshot(self) -> list[dict[str, Any]]:
        return [
            {
                "signal": number,
                "registration": describe_handle(handle),
            }
            for number, handle in sorted(self._signal_handlers.items())
        ]


def run_partial_failure_scenario() -> dict[str, Any]:
    return asyncio.run(_partial_failure_async())


async def _partial_failure_async() -> dict[str, Any]:
    from anyio._backends._asyncio import _SignalReceiver

    recorder = Recorder("partial_failure")
    sig_first = signal.SIGUSR1
    sig_second = signal.SIGUSR2
    registry = RegistrationDouble()
    host_events: list[str] = []

    def host_first() -> None:
        host_events.append(sig_first.name)

    def host_second() -> None:
        host_events.append(sig_second.name)

    # The host registered its own maintenance handlers through the same
    # loop-registration contract before the guard service started.
    registry.add_signal_handler(sig_first, host_first)
    registry.add_signal_handler(sig_second, host_second)
    registry.arm_partial_failure()
    recorder.timeline.append(
        {
            "seq": recorder._next_seq(),
            "kind": "registration",
            "phase": "host_preexisting",
            "registration": {"registry": registry.registry_snapshot()},
        }
    )

    receiver = _SignalReceiver((sig_first, sig_second))
    receiver._loop = registry  # route the real receiver at the double

    failure: BaseException | None = None
    try:
        receiver.__enter__()
    except BaseException as exc:
        failure = exc

    recorder.check(
        "partial_failure_propagates",
        isinstance(failure, RuntimeError),
        f"{type(failure).__name__}: {failure}",
    )
    recorder.timeline.append(
        {
            "seq": recorder._next_seq(),
            "kind": "registration",
            "phase": "after_failed_enter",
            "registration": {
                "calls": registry.calls,
                "registry": registry.registry_snapshot(),
            },
        }
    )

    leftover_receiver = [
        number
        for number, handle in registry._signal_handlers.items()
        if getattr(handle, "_callback", None) is receiver._deliver
    ]
    recorder.check(
        "no_receiver_registration_survives_partial_failure",
        not leftover_receiver,
        f"receiver._deliver still registered for signals {leftover_receiver}",
    )

    host_callbacks = {host_first, host_second}
    host_records_restored = all(
        getattr(handle, "_callback", None) in host_callbacks
        for handle in registry._signal_handlers.values()
    )
    recorder.check(
        "host_registrations_restored_after_partial_failure",
        host_records_restored and len(registry._signal_handlers) == 2,
        json.dumps(registry.registry_snapshot(), ensure_ascii=False),
    )

    # Replay normal control events through the restored registry and prove the
    # host callbacks (not the dead receiver) actually receive them.
    registry.deliver(sig_first)
    registry.deliver(sig_second)
    for event_name in (sig_first.name, sig_second.name):
        recorder.record_delivery(
            "host", signal.Signals[event_name], "after_partial_failure_rollback"
        )
    recorder.check(
        "host_receives_replayed_events_after_rollback",
        sorted(host_events) == sorted((sig_first.name, sig_second.name)),
        f"host delivery log={host_events}",
    )
    return recorder.result(backend="asyncio_registration_double")


class NaiveRegistryDouble:
    """Backend registry double with no prior-registration restoration path."""

    def __init__(self) -> None:
        self.current: dict[int, tuple[Any, tuple[Any, ...]]] = {}

    def add_signal_handler(self, sig: int, callback: Any, *args: Any) -> None:
        self.current[int(sig)] = (callback, tuple(args))

    def remove_signal_handler(self, sig: int) -> None:
        self.current.pop(int(sig), None)

    def dispatch(self, sig: int) -> str:
        entry = self.current.get(int(sig))
        if entry is None:
            return "no_registered_handler"
        callback, args = entry
        callback(*args)
        return callback_name(callback)


class LegacyTakeoverReceiver:
    """The pre-fix receiver contract: replace on enter, remove on exit."""

    def __init__(
        self, signals: tuple[signal.Signals, ...], loop: NaiveRegistryDouble
    ) -> None:
        self._signals = signals
        self._loop = loop
        self._handled: set[signal.Signals] = set()
        self.delivered: list[int] = []

    def _deliver(self, signum: signal.Signals) -> None:
        self.delivered.append(int(signum))

    def __enter__(self) -> LegacyTakeoverReceiver:
        for sig in set(self._signals):
            self._loop.add_signal_handler(sig, self._deliver, sig)
            self._handled.add(sig)
        return self

    def __exit__(self, *exc: object) -> None:
        for sig in self._handled:
            self._loop.remove_signal_handler(sig)


def run_unsupported_backend_scenario() -> dict[str, Any]:
    recorder = Recorder("backend_matrix_unsupported_double")
    registry = NaiveRegistryDouble()
    host_calls: list[int] = []

    def host_maintenance() -> None:
        host_calls.append(int(CONTROL_SIGNAL))

    # The host registered its handler in a backend that only keeps the latest
    # registration and offers no way to snapshot/restore the previous one.
    registry.add_signal_handler(CONTROL_SIGNAL, host_maintenance)
    recorder.timeline.append(
        {
            "seq": recorder._next_seq(),
            "kind": "registration",
            "phase": "host_registered_on_unsupported_registry",
            "registration": {
                "current_callback": callback_name(
                    registry.current[int(CONTROL_SIGNAL)][0]
                )
            },
        }
    )

    receiver = LegacyTakeoverReceiver((CONTROL_SIGNAL,), registry)
    with receiver:
        takeover_dispatch = registry.dispatch(CONTROL_SIGNAL)
        recorder.record_delivery("receiver", CONTROL_SIGNAL, "legacy_takeover_active")
        recorder.check(
            "unsupported_backend_receiver_takes_over",
            takeover_dispatch.endswith("_deliver")
            and receiver.delivered == [int(CONTROL_SIGNAL)],
            f"dispatch reached {takeover_dispatch}; receiver log={receiver.delivered}",
        )

    recorder.timeline.append(
        {
            "seq": recorder._next_seq(),
            "kind": "registration",
            "phase": "legacy_receiver_exited",
            "registration": {"current_registry": registry.current},
        }
    )

    # The next maintenance request is replayed after the service exited.
    post_exit_dispatch = registry.dispatch(CONTROL_SIGNAL)
    recorder.timeline.append(
        {
            "seq": recorder._next_seq(),
            "kind": "delivery",
            "phase": "post_exit_replay_attempt",
            "delivery": {
                "who": "none",
                "signal": CONTROL_SIGNAL.name,
                "pid": os.getpid(),
                "dispatch": post_exit_dispatch,
            },
        }
    )
    recorder.check(
        "unsupported_mode_has_no_host_restore",
        post_exit_dispatch == "no_registered_handler" and not host_calls,
        f"post-exit dispatch={post_exit_dispatch}; host calls={host_calls}",
    )
    recorder.check(
        "capability_conclusion_recorded",
        True,
        "this registry double has no prior-handler snapshot/restore contract; "
        "the loss is reproducible by re-running this audit",
    )
    return recorder.result(backend="minimal_registration_double")


def run_child_process(scenario: str) -> dict[str, Any]:
    fd, out_name = tempfile.mkstemp(
        prefix="signal-audit-", suffix=".json", dir=os.environ.get("TMPDIR") or None
    )
    os.close(fd)
    out_path = Path(out_name)
    try:
        completed = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--child",
                scenario,
                "--out",
                str(out_path),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=CHILD_TIMEOUT_SECONDS,
            check=False,
        )
        if completed.returncode == 0 and out_path.exists():
            return json.loads(out_path.read_text(encoding="utf-8"))

        tail = (completed.stderr or completed.stdout or "").strip().splitlines()[-12:]
        return {
            "scenario": scenario,
            "pid": None,
            "ok": False,
            "backend": "isolated_process",
            "checks": [
                {
                    "name": "isolated_child_process",
                    "ok": False,
                    "detail": (
                        f"child exited with returncode={completed.returncode} "
                        f"(negative means killed by signal {-completed.returncode}); "
                        f"output tail: {' | '.join(tail)}"
                    ),
                }
            ],
            "timeline": [],
        }
    except subprocess.TimeoutExpired:
        return {
            "scenario": scenario,
            "pid": None,
            "ok": False,
            "backend": "isolated_process",
            "checks": [
                {"name": "isolated_child_process", "ok": False, "detail": "timed out"}
            ],
            "timeline": [],
        }
    finally:
        try:
            out_path.unlink()
        except OSError:
            pass


def capability_matrix(scenarios: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_name = {scenario["scenario"]: scenario for scenario in scenarios}
    return [
        {
            "backend": "asyncio (real event loop, POSIX)",
            "registration_mechanism": "loop.add_signal_handler -> loop._signal_handlers",
            "restore_mode": "restore the host's exact loop registration (callback + args)",
            "supported": by_name.get("normal_exit", {}).get("ok", False)
            and by_name.get("early_exit", {}).get("ok", False)
            and by_name.get("restart", {}).get("ok", False)
            and by_name.get("partial_failure", {}).get("ok", False),
            "evidence_scenarios": [
                "normal_exit",
                "early_exit",
                "restart",
                "partial_failure",
            ],
        },
        {
            "backend": "trio (real, POSIX)",
            "registration_mechanism": "trio.open_signal_receiver -> signal.signal",
            "restore_mode": "trio saves and restores the previous Python signal handler",
            "supported": by_name.get("trio_host", {}).get("ok", False),
            "evidence_scenarios": ["trio_host"],
        },
        {
            "backend": "Windows (stdlib signal path)",
            "registration_mechanism": "loop.add_signal_handler is unavailable; the signal tests skip on win32",
            "restore_mode": "not applicable: open_signal_receiver is unsupported there",
            "supported": False,
            "evidence_scenarios": [
                "tests/test_signals.py win32 skipif",
                "sys.platform probe",
            ],
        },
        {
            "backend": "minimal registration double (no restore contract)",
            "registration_mechanism": "single-slot replacement registry",
            "restore_mode": "none: previous registration is discarded on takeover/removal",
            "supported": False,
            "evidence_scenarios": ["backend_matrix_unsupported_double"],
        },
    ]


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    meta = report["meta"]
    lines.append("# Signal receiver restoration audit")
    lines.append("")
    lines.append(f"- Generated: `{meta['generated_at']}`")
    lines.append(f"- Interpreter: `{meta['python']}` on `{meta['platform']}`")
    lines.append(f"- AnyIO: `{meta['anyio_file']}`")
    lines.append(
        f"- Overall result: **{'PASS' if report['summary']['ok'] else 'FAIL'}** "
        f"({report['summary']['passed']}/{report['summary']['total_checks']} checks)"
    )
    lines.append("")
    lines.append("## Who handles the maintenance signal?")
    lines.append("")
    lines.append(
        "- While the AnyIO guard receiver is open, the receiver's registration is the "
        "current recipient and the control event is delivered to it."
    )
    lines.append(
        "- After the receiver scope closes normally, after an early service exit, after a "
        "restart cycle, and after rollback from partial initialization failure, the host's "
        "original registration is the current recipient again and the next control event is "
        "delivered to the host."
    )
    lines.append(
        "- A backend/registry without a prior-registration restore contract cannot provide "
        "this guarantee; the last matrix row reproduces that loss with a test double."
    )
    lines.append("")
    lines.append("## Backend capability matrix (re-checkable)")
    lines.append("")
    lines.append(
        "| Backend | Registration mechanism | Restore mode | Supported | Evidence |"
    )
    lines.append("| --- | --- | --- | --- | --- |")
    lines.extend(
        f"| {row['backend']} | {row['registration_mechanism']} | {row['restore_mode']} "
        f"| {'yes' if row['supported'] else 'no'} | {', '.join(row['evidence_scenarios'])} |"
        for row in report["backend_capability_matrix"]
    )
    lines.append("")

    for scenario in report["scenarios"]:
        lines.append(
            f"## Scenario: `{scenario['scenario']}` — {'PASS' if scenario['ok'] else 'FAIL'}"
        )
        lines.append("")
        lines.append("| Check | Result | Detail |")
        lines.append("| --- | --- | --- |")
        for check in scenario["checks"]:
            detail = str(check["detail"]).replace("|", "\\|").replace("\n", " ")
            if len(detail) > 220:
                detail = detail[:217] + "..."
            lines.append(
                f"| {check['name']} | {'ok' if check['ok'] else 'FAILED'} | {detail} |"
            )
        lines.append("")
        lines.append(
            "| # | Phase | Current receiver registration record | Actual control-event delivery |"
        )
        lines.append("| --- | --- | --- | --- |")
        for item in scenario.get("timeline", []):
            seq = item["seq"]
            phase = item.get("phase", "")
            registration_cell = ""
            delivery_cell = ""
            if item["kind"] == "registration":
                payload = item["registration"]
                if "loop_registry" in payload or "os_handler" in payload:
                    loop_reg = payload.get("loop_registry")
                    callback = loop_reg["callback"] if loop_reg else "-"
                    registration_cell = (
                        f"loop={callback}; os={payload.get('os_handler')}"
                    )
                else:
                    registration_cell = (
                        "`" + json.dumps(payload, ensure_ascii=False) + "`"
                    )
            else:
                delivery = item["delivery"]
                delivery_cell = (
                    f"**{delivery['who']}** <- {delivery['signal']} "
                    f"(pid {delivery['pid']})"
                )
                if delivery.get("dispatch"):
                    delivery_cell += f"; dispatch={delivery['dispatch']}"
            reg_cell = registration_cell.replace("|", "\\|")
            del_cell = delivery_cell.replace("|", "\\|")
            lines.append(f"| {seq} | {phase} | {reg_cell} | {del_cell} |")
        lines.append("")

    lines.append("## Reproduce")
    lines.append("")
    lines.append("```sh")
    lines.append(".venv/bin/python tests/signal_restore_audit.py")
    lines.append("```")
    lines.append("")
    lines.append(
        "The machine-readable side-by-side record is `verification/signal-restore-report.json`."
    )
    lines.append("")
    return "\n".join(lines)


def run_audit() -> dict[str, Any]:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    started = time.time()
    if sys.platform == "win32":
        report = {
            "meta": {
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "python": sys.version.split()[0],
                "platform": platform.platform(),
                "anyio_file": str(anyio.__file__),
                "duration_seconds": 0.0,
            },
            "summary": {
                "ok": False,
                "passed": 0,
                "total_checks": 0,
                "reason": "win32-skip",
            },
            "backend_capability_matrix": capability_matrix([]),
            "scenarios": [],
        }
        REPORT_JSON.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        REPORT_MD.write_text(render_markdown(report), encoding="utf-8")
        return report

    def run_inprocess(name: str, factory: Any) -> dict[str, Any]:
        try:
            return factory()
        except Exception as exc:
            return {
                "scenario": name,
                "pid": os.getpid(),
                "ok": False,
                "backend": "in_process_double",
                "checks": [
                    {
                        "name": "scenario_execution",
                        "ok": False,
                        "detail": f"{type(exc).__name__}: {exc}",
                    }
                ],
                "timeline": [],
            }

    scenarios = [
        run_child_process("normal_exit"),
        run_child_process("early_exit"),
        run_child_process("restart"),
        run_child_process("trio_host"),
        run_inprocess("partial_failure", run_partial_failure_scenario),
        run_inprocess(
            "backend_matrix_unsupported_double", run_unsupported_backend_scenario
        ),
    ]
    checks = [check for scenario in scenarios for check in scenario["checks"]]
    report = {
        "meta": {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "anyio_file": str(anyio.__file__),
            "duration_seconds": round(time.time() - started, 2),
        },
        "summary": {
            "ok": all(check["ok"] for check in checks),
            "passed": sum(1 for check in checks if check["ok"]),
            "total_checks": len(checks),
        },
        "backend_capability_matrix": capability_matrix(scenarios),
        "scenarios": scenarios,
    }
    REPORT_JSON.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    REPORT_MD.write_text(render_markdown(report), encoding="utf-8")
    return report


def _child_main(scenario: str, out_path: str) -> int:
    if scenario == "normal_exit":
        result = asyncio.run(child_normal_exit())
    elif scenario == "early_exit":
        result = asyncio.run(child_early_exit())
    elif scenario == "restart":
        result = asyncio.run(child_restart())
    elif scenario == "trio_host":
        result = anyio.run(child_trio_host, backend="trio")
    else:
        raise SystemExit(f"unknown audit child scenario: {scenario}")

    Path(out_path).write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return 0 if result.get("ok") else 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--child", help="run a single isolated scenario child")
    parser.add_argument("--out", help="JSON output path for a child result")
    args = parser.parse_args(argv)

    if args.child:
        if not args.out:
            parser.error("--out is required with --child")
        return _child_main(args.child, args.out)

    report = run_audit()
    summary = report["summary"]
    print(
        f"signal restore audit: {summary['passed']}/{summary['total_checks']} checks passed "
        f"-> {REPORT_MD}"
    )
    for scenario in report["scenarios"]:
        status = "PASS" if scenario["ok"] else "FAIL"
        print(f"  [{status}] {scenario['scenario']}")
        for check in scenario["checks"]:
            if not check["ok"]:
                print(f"      - {check['name']}: {check['detail']}")
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
