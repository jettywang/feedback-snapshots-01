"""Acceptance evaluation for the T10 broadcast cutover drill.

Every criterion from the task statement becomes an explicit, data-backed
check.  The verifier consumes only evidence collected from real Kombu clients
and the RabbitMQ management API; it never trusts the orchestrator's intent.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

P99_LIMIT_MS = 100.0

EXISTING_ROLES = ["indep-a", "indep-b", "workers", "backlog"]
INDEPENDENT_ROLES = ["indep-a", "indep-b"]
SHARED_ROLES = ["workers", "backlog"]
LATE_ROLE = "late"


def _check(checks: list[dict], check_id: str, title: str, ok: bool, detail: str) -> bool:
    checks.append({"id": check_id, "title": title, "ok": bool(ok), "detail": detail})
    return bool(ok)


def _read_publish_seqs(run_dir: Path) -> list[int]:
    path = Path(run_dir) / "publish.jsonl"
    seqs: list[int] = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                seqs.append(int(json.loads(line)["seq"]))
    return seqs


def evaluate_aligned(config, evidence: dict[str, Any]) -> dict:
    checks: list[dict] = []
    run_dir = Path(config.run_dir)
    events = config.events
    cutover_boundary = config.cutover_boundary_seq
    late_boundary = config.late_boundary_seq
    reload_at = config.reload_at_seq

    producer_report = evidence.get("producer_report") or {}
    publish_seqs = evidence.get("publish_seqs") or _read_publish_seqs(run_dir)

    # 1. Exactly 500 numbered events, in order, from the independent producer.
    _check(
        checks, "producer_500_sequenced",
        "独立容器发送 500 个带序号事件且序号完整有序",
        publish_seqs == list(range(1, events + 1)),
        f"publish records={len(publish_seqs)}, first={publish_seqs[:1]}, last={publish_seqs[-1:]}, "
        f"expected 1..{events}",
    )

    # 2. Normal publish response P99 <= 100 ms (dual-write call measured).
    pub_stats = (producer_report.get("publish_response") or {})
    p99 = float(pub_stats.get("p99_ms", 0.0))
    _check(
        checks, "publish_p99_under_100ms",
        "正常双写发布响应 P99 ≤ 100ms",
        p99 > 0 and p99 <= P99_LIMIT_MS,
        f"publish latency stats={pub_stats} (limit {P99_LIMIT_MS}ms)",
    )

    snapshots: dict[str, dict] = evidence.get("role_snapshots", {})

    # 3/4. Every pre-existing subscription/group owns exactly one business copy
    #      of every event in 1..N, with exactly one handler execution per seq.
    for role_key in EXISTING_ROLES:
        snap = snapshots.get(role_key, {})
        seqs = snap.get("seqs", [])
        expected = set(range(1, events + 1))
        actual = set(seqs)
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        exec_counts = {int(seq): count for seq, count in snap.get("exec_counts", {}).items()}
        multi_exec = {seq: count for seq, count in exec_counts.items() if count != 1}
        is_shared = role_key in SHARED_ROLES
        title = (
            f"共用组 {role_key} 全窗口总共处理一份（无丢件/无重复业务执行）"
            if is_shared
            else f"独立订阅 {role_key} 切换前中后各得一份（1..{events} 恰好一次）"
        )
        ok = not missing and not extra and not multi_exec and snap.get("business_processed") == events
        detail = (
            f"business_processed={snap.get('business_processed')}, missing={missing[:10]},"
            f" extra={extra[:10]}, non_single_exec={dict(list(multi_exec.items())[:10])},"
            f" transport_deliveries={snap.get('transport_deliveries_total')},"
            f" suppressed_duplicates={snap.get('duplicate_deliveries_suppressed')},"
            f" by_broker={snap.get('deliveries_by_broker')}"
        )
        if is_shared:
            replicas = snap.get("replicas_seen", [])
            replica_ok = len(replicas) >= 2
            detail += f", competing_replicas_seen={replicas}"
            ok = ok and replica_ok
            _check(checks, f"shared_{role_key}_once", title, ok, detail)
        else:
            _check(checks, f"indep_{role_key}_one_copy", title, ok, detail)

    # 5. The deliberately backlogged old-side group was observed with a real
    #    backlog at reload and then fully drained without loss.
    backlog = evidence.get("backlog", {})
    depth_at_reload = int(backlog.get("depth_at_reload", -1))
    drained = bool(backlog.get("drained"))
    _check(
        checks, "old_backlog_observed_and_cleared",
        f"旧端积压组在重载时确有积压(≥{config.backlog_min_depth})且随后清零不丢件",
        depth_at_reload >= config.backlog_min_depth and drained,
        f"depth_at_reload={depth_at_reload} (reload seq≈{reload_at}), "
        f"depth_after={backlog.get('depth_after')}, drained={drained}, "
        f"drain_observed_at_seq={backlog.get('drain_observed_at_seq')}",
    )

    # 6. Late subscription joined only after cutover confirmation: exact suffix.
    late_snap = snapshots.get(LATE_ROLE, {})
    late_seqs = set(late_snap.get("seqs", []))
    expected_late = set(range(late_boundary + 1, events + 1))
    late_ok = late_seqs == expected_late
    _check(
        checks, "late_subscription_boundary",
        f"切换确认后新增订阅 {LATE_ROLE} 只收声明边界 {late_boundary} 之后的事件",
        late_ok,
        f"received={late_snap.get('seq_min')}..{late_snap.get('seq_max')} count={late_snap.get('business_processed')}, "
        f"expected {late_boundary + 1}..{events} count={len(expected_late)}, "
        f"outside_history={sorted(late_seqs - expected_late)[:10]}, "
        f"by_broker={late_snap.get('deliveries_by_broker')}",
    )
    confirmation = evidence.get("cutover_confirmation") or {}
    late_registration = evidence.get("late_registration") or {}
    _check(
        checks, "late_registered_after_confirmation",
        "新增订阅声明时间晚于切换确认标记",
        bool(confirmation.get("confirmed")) and late_registration.get("after_confirmation") is True,
        f"confirmation={confirmation.get('confirmed')} at boundary={confirmation.get('boundary_seq')}; "
        f"late boundary={late_registration.get('boundary_seq')} after_confirmation="
        f"{late_registration.get('after_confirmation')}",
    )

    # 7. Both RabbitMQ generations kept receiving the stream (dual write).
    broker_cov_ok = True
    coverage_detail = {}
    for role_key in EXISTING_ROLES:
        by_broker = (snapshots.get(role_key, {}) or {}).get("deliveries_by_broker", {})
        coverage_detail[role_key] = by_broker
        if "old" not in by_broker or "new" not in by_broker:
            broker_cov_ok = False
    late_by_broker = late_snap.get("deliveries_by_broker", {})
    if late_by_broker.get("new") != late_snap.get("transport_deliveries_total") or "old" in late_by_broker:
        broker_cov_ok = False
    _check(
        checks, "dual_brokers_received_stream",
        "两个 RabbitMQ 实例都持续接收事件，且各代交付在账本中可区分",
        broker_cov_ok,
        f"delivery coverage={coverage_detail}; late={late_by_broker}",
    )

    # 8. Broker-side topology cross-check via management API.
    topo = evidence.get("broker_topology", {})
    old_topo = topo.get("old_final", {}) or {}
    new_topo = topo.get("new_final", {}) or {}
    prefix = f"t10-{config.run_id}-"
    expected_existing_queues = {config.indep_queue("indep-a"), config.indep_queue("indep-b"),
                                 config.group_queue("workers"), config.group_queue("backlog")}
    expected_all_queues = expected_existing_queues | {config.indep_queue(LATE_ROLE)}

    old_bound = set(old_topo.get("bound_queues_of_exchange", []))
    new_bound = set(new_topo.get("bound_queues_of_exchange", []))
    topology_ok = expected_existing_queues <= old_bound and expected_all_queues <= new_bound
    durable_map = {q["name"]: q for q in old_topo.get("queues", []) + new_topo.get("queues", [])}
    durable_ok = all(bool(durable_map.get(name, {}).get("durable")) for name in expected_all_queues)
    _check(
        checks, "broker_topology_bindings_durable",
        "管理 API 核对：fanout 绑定与持久队列在两端真实存在",
        topology_ok and durable_ok,
        f"old_bound_missing={sorted(expected_existing_queues - old_bound)}; "
        f"new_bound_missing={sorted(expected_all_queues - new_bound)}; "
        f"all_durable={durable_ok}",
    )

    # 9. Final state after switch-back: existing fleet authoritative on OLD
    #    with the expected competing/independent consumers; late stays on NEW.
    #    Runtime consumer counts come from AMQP passive declare (the fixture's
    #    management HTTP surface only exposes topology records).
    amqp_stats = evidence.get("broker_amqp_stats", {}) or {}
    old_amqp = amqp_stats.get("old", {}) or {}
    new_amqp = amqp_stats.get("new", {}) or {}

    def consumer_count(stats_map: dict, queue: str) -> int:
        entry = stats_map.get(queue)
        if isinstance(entry, dict):
            return int(entry.get("consumers", 0) or 0)
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            return int(entry[1])
        return 0

    def message_count(stats_map: dict, queue: str) -> int | None:
        entry = stats_map.get(queue)
        if isinstance(entry, dict):
            return int(entry.get("messages", 0) or 0)
        if isinstance(entry, (list, tuple)) and len(entry) >= 1:
            return int(entry[0])
        return None

    q_indep_a = config.indep_queue("indep-a")
    q_indep_b = config.indep_queue("indep-b")
    q_workers = config.group_queue("workers")
    q_backlog = config.group_queue("backlog")
    q_late = config.indep_queue(LATE_ROLE)

    final_consumer_ok = (
        consumer_count(old_amqp, q_indep_a) == 1
        and consumer_count(old_amqp, q_indep_b) == 1
        and consumer_count(old_amqp, q_workers) == 2
        and consumer_count(old_amqp, q_backlog) == 2
        and consumer_count(new_amqp, q_late) == 1
        and consumer_count(new_amqp, q_indep_a) == 0
        and consumer_count(new_amqp, q_workers) == 0
    )
    old_existing_empty = all(
        message_count(old_amqp, q) in (0, None)
        for q in (q_indep_a, q_indep_b, q_workers, q_backlog)
    )
    late_empty = message_count(new_amqp, q_late) == 0
    final_empty = old_existing_empty and late_empty
    _check(
        checks, "final_switchback_ownership",
        "回切后现有订阅回到旧端权威消费（独立1消费者/共用组2副本竞争），新增组留在新端且队列清空",
        final_consumer_ok and final_empty,
        f"AMQP old stats={ {q: old_amqp.get(q) for q in (q_indep_a, q_indep_b, q_workers, q_backlog)} }; "
        f"AMQP new late={new_amqp.get(q_late)}, new indep-a consumers={consumer_count(new_amqp, q_indep_a)}; "
        f"management consumer_counts old={old_topo.get('consumer_counts')} new={new_topo.get('consumer_counts')}",
    )

    # 10. Required phase timeline is present.
    phases = evidence.get("timeline_phases", [])
    required_phases = [
        "setup_topology", "producers_started", "backlog_observed", "smooth_reload",
        "backlog_drained", "barrier_cutover", "old_drained_to_boundary", "cutover_handoff",
        "cutover_confirmed", "producer_resumed_after_cutover", "barrier_late",
        "late_subscription_declared", "producer_done", "new_catchup_complete",
        "switchback_start", "switchback_tail_drained", "final_reload", "settled",
    ]
    missing_phases = [phase for phase in required_phases if phase not in phases]
    _check(
        checks, "choreography_phases_complete",
        "演练包含积压观测、平滑重载、切换确认、边界新增、回切与收尾全流程",
        not missing_phases,
        f"missing_phases={missing_phases}; observed={phases}",
    )

    all_pass = all(check["ok"] for check in checks)
    report = {
        "task": "SS-261208-T10",
        "mode": config.mode,
        "run_id": config.run_id,
        "acceptance_pass": all_pass,
        "criteria": {
            "events": events,
            "publish_p99_limit_ms": P99_LIMIT_MS,
            "cutover_boundary_seq": cutover_boundary,
            "late_boundary_seq": late_boundary,
            "reload_at_seq": reload_at,
        },
        "publish_metrics": producer_report.get("publish_response"),
        "broker_publish_metrics": {
            "old": producer_report.get("old_broker_publish"),
            "new": producer_report.get("new_broker_publish"),
        },
        "role_accounting": snapshots,
        "backlog": backlog,
        "cutover_confirmation": confirmation,
        "late_registration": late_registration,
        "broker_topology": topo,
        "broker_amqp_stats": evidence.get("broker_amqp_stats", {}),
        "timeline_phases": phases,
        "checks": checks,
    }
    return report


def print_summary(report: dict) -> None:
    print("=" * 78)
    print(f"T10 CUTover DRILL  run={report['run_id']} mode={report['mode']}")
    print("=" * 78)
    metrics = report.get("publish_metrics") or {}
    print(
        f"publish P50={metrics.get('p50_ms')}ms P95={metrics.get('p95_ms')}ms "
        f"P99={metrics.get('p99_ms')}ms max={metrics.get('max_ms')}ms "
        f"(limit {report['criteria']['publish_p99_limit_ms']}ms)"
    )
    for role, snap in (report.get("role_accounting") or {}).items():
        print(
            f"  {role:10s} processed={snap.get('business_processed'):>3} "
            f"range={snap.get('seq_min')}..{snap.get('seq_max')} "
            f"transport={snap.get('transport_deliveries_total')} "
            f"dup_suppressed={snap.get('duplicate_deliveries_suppressed')} "
            f"by_broker={snap.get('deliveries_by_broker')}"
        )
    print("-" * 78)
    for check in report["checks"]:
        mark = "PASS" if check["ok"] else "FAIL"
        print(f"[{mark}] {check['id']}: {check['title']}")
        print(f"       {check['detail']}")
    print("-" * 78)
    print("ACCEPTANCE:", "PASS ✅" if report["acceptance_pass"] else "FAIL ❌")
    print("=" * 78)


def write_report(report: dict, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
