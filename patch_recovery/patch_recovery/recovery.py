"""Recovery orchestration: gated execution with last-moment identity checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .model import Decision
from .reconcile import RecoveryPlan, classify_dist
from .uninstaller import ReceiptLostError, UninstallRequest


@dataclass
class ExecutionRecord:
    action_id: str
    name: str
    status: str  # executed | dry_run | skipped_absent | skipped_identity_changed | skipped_not_removable | blocked | receipt_lost | failed
    detail: str
    argv: list[str] = field(default_factory=list)
    returncode: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "argv": self.argv,
            "returncode": self.returncode,
        }


@dataclass
class ExecutionOutcome:
    records: list[ExecutionRecord]
    post_inventory: Any
    post_classifications: list[Any]

    @property
    def executed_names(self) -> list[str]:
        return [record.name for record in self.records if record.status == "executed"]


def execute_plan(
    plan: RecoveryPlan,
    inventory: Any,
    uninstaller: Any,
    lock: Any,
    registry: Any,
    *,
    dry_run: bool = False,
    rescan: Callable[[], Any] | None = None,
) -> ExecutionOutcome:
    """Execute plan actions one by one with a fresh identity re-check.

    The last-moment check closes the race where another process swaps a
    same-name package between planning and execution: an action whose target
    fingerprint no longer classifies as deterministically non-compliant is
    skipped instead of uninstalled by name.
    """
    records: list[ExecutionRecord] = []
    for action in plan.actions:
        fresh = rescan() if rescan is not None else inventory
        current = fresh.find_fp(action.target_fp)
        if current is None:
            records.append(
                ExecutionRecord(
                    action.action_id, action.name, "skipped_absent",
                    "执行前复查：目标身份已不存在（可能已被前一步清除）", action.argv,
                )
            )
            continue

        classification = classify_dist(current, lock, registry)
        if classification.decision != Decision.REMOVE_NONCOMPLIANT.value:
            records.append(
                ExecutionRecord(
                    action.action_id, action.name, "skipped_not_removable",
                    f"执行前身份闸门拦截：当前 {current.canonical}=={current.version} "
                    f"指纹 {current.fp} 判定为 {classification.verdict}/"
                    f"{classification.decision}，不满足确定性不合规条件；"
                    f"原因：{'；'.join(classification.reasons)}",
                    action.argv,
                )
            )
            continue

        if dry_run:
            records.append(
                ExecutionRecord(
                    action.action_id, action.name, "dry_run",
                    f"演练/预演：将执行 {' '.join(action.argv)}", action.argv,
                )
            )
            continue

        request = UninstallRequest(
            action_id=action.action_id,
            sequence=len(records) + 1,
            env_id=action.env_id,
            python_executable=fresh.env.python_executable,
            name=action.name,
            target_fp=action.target_fp,
            identity=action.identity,
            argv=action.argv,
        )
        try:
            result = uninstaller.uninstall(request)
        except ReceiptLostError as exc:
            records.append(
                ExecutionRecord(
                    action.action_id, action.name, "receipt_lost",
                    f"卸载已发出但回执丢失（{exc.phase}）；按规程转入失回执复查流程",
                    action.argv,
                )
            )
            continue

        status = "executed" if result.returncode == 0 else "failed"
        records.append(
            ExecutionRecord(
                action.action_id, action.name, status,
                result.stdout.strip() or result.stderr.strip() or "uninstall completed",
                action.argv, result.returncode,
            )
        )

    post_inventory = rescan() if rescan is not None else inventory
    post_classifications = [
        classify_dist(dist, lock, registry) for dist in post_inventory.dists
    ]
    return ExecutionOutcome(records=records, post_inventory=post_inventory,
                            post_classifications=post_classifications)


def run_recovery(
    plan: RecoveryPlan,
    inventory: Any,
    uninstaller: Any,
    lock: Any,
    registry: Any,
    *,
    dry_run: bool = False,
    rescan: Callable[[], Any] | None = None,
    force: bool = False,
) -> ExecutionOutcome | None:
    """Gate the whole recovery on environment-target agreement.

    A plan carrying ``env_blocks`` (stale journal pointing at another
    interpreter/environment) is refused unless ``force`` is explicitly set.
    Returns ``None`` when blocked (and performs no uninstall calls).
    """
    if plan.blocked and not force:
        return None
    return execute_plan(
        plan, inventory, uninstaller, lock, registry,
        dry_run=dry_run, rescan=rescan,
    )
