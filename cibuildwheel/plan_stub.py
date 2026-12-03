from __future__ import annotations

__lazy_modules__ = {
    "cibuildwheel.plan",
    "collections",
    "dataclasses",
}

import dataclasses
from collections.abc import Mapping
from typing import Any

from cibuildwheel.plan import BuildPlan, PlanStep, SourceRef


@dataclasses.dataclass(frozen=True)
class CallRecord:
    """
    One call the local stub made while driving a :class:`BuildPlan`.

    This is the execution-side counterpart of :class:`PlanStep`: it records
    the actual ordered call sequence (including which target and source layer
    each command came from) so reviewers can distinguish a shared platform
    preparation from commands that only run for one target.
    """

    seq: int
    step_id: str
    phase: str
    runner: str
    scope: str
    group: str
    target: str | None
    anchor_target: str | None
    shared: bool
    command: str
    argv: list[str] | None
    env: dict[str, str]
    source: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @property
    def source_ref(self) -> SourceRef:
        return SourceRef(**self.source)


class StubCommandRunner:
    """
    A command runner that is a local test double for
    :func:`cibuildwheel.util.cmd.shell` / :func:`cibuildwheel.util.cmd.call`.

    Instead of spawning subprocesses it appends a :class:`CallRecord` for
    every planned step, preserving the exact call order the plan executor
    drives.
    """

    def __init__(self) -> None:
        self.calls: list[CallRecord] = []

    def record(self, step: PlanStep, *, env: Mapping[str, str]) -> CallRecord:
        record = CallRecord(
            seq=len(self.calls),
            step_id=step.step_id,
            phase=step.phase,
            runner=step.runner,
            scope=step.scope,
            group=step.group,
            target=step.target,
            anchor_target=step.anchor_target,
            shared=step.shared,
            command=step.command,
            argv=list(step.argv) if step.argv is not None else None,
            env=dict(sorted(env.items())),
            source=step.source.to_dict(),
        )
        self.calls.append(record)
        return record


@dataclasses.dataclass(frozen=True)
class ExecutionRecord:
    platform: str
    calls: tuple[CallRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "calls": [call.to_dict() for call in self.calls],
        }

    def phases(self) -> list[str]:
        return [call.phase for call in self.calls]

    def filter_calls(
        self,
        *,
        phase: str | None = None,
        scope: str | None = None,
        target: str | None = None,
        shared: bool | None = None,
    ) -> list[CallRecord]:
        result: list[CallRecord] = []
        for call in self.calls:
            if phase is not None and call.phase != phase:
                continue
            if scope is not None and call.scope != scope:
                continue
            if target is not None and call.target != target:
                continue
            if shared is not None and call.shared != shared:
                continue
            result.append(call)
        return result

    def shared_preparation_calls(self) -> list[CallRecord]:
        return self.filter_calls(phase="before_all", scope="platform", shared=True)


class StubPlanExecutor:
    """
    Drives a review plan with the stub runner using cibuildwheel's execution
    convention:

    * platform-group preparation (``before_all``) is emitted once per platform
      group, anchored at the first selected target's resolved options (this
      is exactly what ``platforms/macos.py`` and friends do);
    * afterwards each selected target's hook pipeline runs in identifier order;
    * target calls carry ``CIBUILDWHEEL_BUILD_IDENTIFIER`` in their environment
      mirroring the real platform loops.
    """

    def __init__(self, runner: StubCommandRunner | None = None) -> None:
        self.runner = runner or StubCommandRunner()

    def execute(
        self,
        plan: BuildPlan,
        *,
        base_environment: Mapping[str, str] | None = None,
    ) -> ExecutionRecord:
        target_env = {
            target.identifier: dict(target.environment_variables) for target in plan.targets
        }
        anchor_identifier = plan.platform_steps[0].anchor_target if plan.platform_steps else None
        if anchor_identifier is None and plan.targets:
            anchor_identifier = plan.targets[0].identifier

        for step in plan.iter_execution_steps():
            env = self._environment_for_step(
                step,
                target_env=target_env,
                anchor_identifier=anchor_identifier,
                base_environment=base_environment,
            )
            self.runner.record(step, env=env)

        return ExecutionRecord(platform=plan.platform, calls=tuple(self.runner.calls))

    @staticmethod
    def _environment_for_step(
        step: PlanStep,
        *,
        target_env: Mapping[str, Mapping[str, str]],
        anchor_identifier: str | None,
        base_environment: Mapping[str, str] | None,
    ) -> dict[str, str]:
        env: dict[str, str] = dict(base_environment or {})
        if step.scope == "platform":
            if anchor_identifier is not None:
                env.update(target_env.get(anchor_identifier, {}))
            if step.platform == "macos":
                env.setdefault("MACOSX_DEPLOYMENT_TARGET", "10.9")
            return env

        if step.target is not None:
            env.update(target_env.get(step.target, {}))
            env["CIBUILDWHEEL_BUILD_IDENTIFIER"] = step.target
        return env


@dataclasses.dataclass(frozen=True)
class ReconciliationIssue:
    code: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class ReconciliationReport:
    ok: bool
    planned_step_count: int
    recorded_call_count: int
    shared_preparation_count: int
    issues: tuple[ReconciliationIssue, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "planned_step_count": self.planned_step_count,
            "recorded_call_count": self.recorded_call_count,
            "shared_preparation_count": self.shared_preparation_count,
            "issues": [issue.to_dict() for issue in self.issues],
        }


def reconcile_plan_record(plan: BuildPlan, record: ExecutionRecord) -> ReconciliationReport:
    """
    Compare the planned step sequence with the recorded stub call sequence and
    verify the shared-preparation convention: the platform ``before_all``
    command must appear exactly once and precede every target-scoped call.
    """
    expected = list(plan.iter_execution_steps())
    issues: list[ReconciliationIssue] = []

    if len(expected) != len(record.calls):
        issues.append(
            ReconciliationIssue(
                code="sequence_length_mismatch",
                detail=f"plan has {len(expected)} steps but the record has {len(record.calls)} calls",
            )
        )

    for index, (step, call) in enumerate(zip(expected, record.calls, strict=False)):
        if step.step_id != call.step_id:
            issues.append(
                ReconciliationIssue(
                    code="step_order_mismatch",
                    detail=f"position {index}: planned {step.step_id!r} but recorded {call.step_id!r}",
                )
            )
        if step.phase != call.phase or step.scope != call.scope or step.target != call.target:
            issues.append(
                ReconciliationIssue(
                    code="step_shape_mismatch",
                    detail=f"position {index}: plan ({step.phase},{step.scope},{step.target}) "
                    f"vs record ({call.phase},{call.scope},{call.target})",
                )
            )

    shared_calls = record.shared_preparation_calls()
    if len(shared_calls) != 1:
        issues.append(
            ReconciliationIssue(
                code="shared_preparation_count",
                detail=(
                    f"expected exactly 1 shared platform before_all call, "
                    f"found {len(shared_calls)}"
                ),
            )
        )
    elif record.calls and record.calls[0] is not shared_calls[0]:
        issues.append(
            ReconciliationIssue(
                code="shared_preparation_order",
                detail="the shared before_all call must be the first call in the execution sequence",
            )
        )

    target_calls = record.filter_calls(scope="target")
    if shared_calls and target_calls and shared_calls[0].seq > target_calls[0].seq:
        issues.append(
            ReconciliationIssue(
                code="shared_preparation_order",
                detail="shared before_all must run before any target-scoped command",
            )
        )

    return ReconciliationReport(
        ok=not issues,
        planned_step_count=len(expected),
        recorded_call_count=len(record.calls),
        shared_preparation_count=len(shared_calls),
        issues=tuple(issues),
    )


def format_execution_record(record: ExecutionRecord) -> str:
    """Render the ordered call sequence as an approver-readable transcript."""
    lines = [f"Stub execution record — platform={record.platform}, {len(record.calls)} calls"]
    for call in record.calls:
        ownership = "SHARED-PLATFORM" if call.scope == "platform" else f"TARGET={call.target}"
        origin = call.source.get("kind", "?")
        lines.append(f"  #{call.seq:02d} [{call.phase:<12}] {ownership:<28} ({origin})")
        lines.append(f"        $ {call.command}")
        lines.append(f"        source: {call.source.get('label', '')}")
    return "\n".join(lines)


def sequence_signature(record: ExecutionRecord) -> list[dict[str, str | int | None]]:
    """Compact comparison-friendly signature of the call sequence."""
    return [
        {
            "seq": call.seq,
            "phase": call.phase,
            "scope": call.scope,
            "target": call.target,
            "shared": call.shared,
            "command": call.command,
            "source_kind": call.source.get("kind"),
            "source_label": call.source.get("label"),
        }
        for call in record.calls
    ]


# Re-exported for type checkers and callers that want the sequence type.
__all__ = [
    "CallRecord",
    "ExecutionRecord",
    "ReconciliationIssue",
    "ReconciliationReport",
    "StubCommandRunner",
    "StubPlanExecutor",
    "format_execution_record",
    "reconcile_plan_record",
    "sequence_signature",
]
