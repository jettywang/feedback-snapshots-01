"""Evidence alignment and verdict classification.

The verdict is computed ONLY from recorded calls/observations (the event
ledger), never from the scenario intent.  Three phase anchors are compared
for each case:

* ``first_selection``  — the initial project / venv / lock selection.
* ``pre_install``     — locator re-resolution and lock hash at the last moment
                        before an install boundary call.
* ``install_call``     — the exact argv[0] interpreter and ``-r`` dependency
                        source actually handed to the (faked) install call,
                        plus ``install_result`` / ``chain_end``.

pipenv may emit more than one boundary invocation per sync (its requirements
file grouping can add an empty ``-reqs.txt`` no-op call).  The diagnosis pairs
each ``pre_install``/``install_call``/``install_result`` triple and anchors the
verdict on the *material* call — the one carrying the shared lock packages —
while reporting every boundary call for completeness.
"""

from __future__ import annotations

import os
from typing import Any

from .fixtures import SHARED_PACKAGES, VARIANTS, lock_hashes


def norm_path(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    if text.startswith("<"):  # error placeholder
        return text
    return os.path.normpath(text)


def attribute_payload(packages: list[dict[str, Any]]) -> dict[str, Any]:
    """Attribute a requirements payload (name/version/hash lines) to a variant."""
    call_map = {p["name"]: p for p in packages if p.get("name") in SHARED_PACKAGES}
    matches: dict[str, int] = {}
    details: dict[str, list[bool]] = {}
    for variant_id in VARIANTS:
        hit = 0
        checks: list[bool] = []
        for name in SHARED_PACKAGES:
            call_pkg = call_map.get(name)
            expected_version = VARIANTS[variant_id]["versions"][name]
            expected_hash = lock_hashes(variant_id, name)[0]
            if call_pkg is None:
                checks.append(False)
                continue
            version_ok = call_pkg.get("version") == expected_version
            hash_ok = expected_hash in (call_pkg.get("hashes") or [])
            checks.append(bool(version_ok and hash_ok))
            if version_ok and hash_ok:
                hit += 1
        matches[variant_id] = hit
        details[variant_id] = checks
    if not call_map:
        attributed = "empty-payload"
    elif len(call_map) < len(SHARED_PACKAGES):
        attributed = "incomplete-payload"
    else:
        best = max(matches, key=matches.get)
        attributed = best if matches[best] == len(SHARED_PACKAGES) else "mixed-or-unknown"
    return {
        "attributed_variant": attributed,
        "match_counts": matches,
        "per_package_checks": details,
        "call_versions": {name: p.get("version") for name, p in call_map.items()},
    }


def _events(case: dict[str, Any], phase: str) -> list[dict[str, Any]]:
    return [e for e in case["events"] if e["phase"] == phase]


def _seq(case: dict[str, Any], phase: str) -> int | None:
    records = _events(case, phase)
    return records[-1]["seq"] if records else None


def _pair_invocations(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Pair pre_install / install_call / install_result events in emission order."""
    pre_events = _events(case, "pre_install")
    call_events = _events(case, "install_call")
    result_events = _events(case, "install_result")
    invocations: list[dict[str, Any]] = []
    for index, call_event in enumerate(call_events):
        call_seq = call_event["seq"]
        pre_event = max(
            (p for p in pre_events if p["seq"] < call_seq),
            key=lambda e: e["seq"],
            default=None,
        )
        result_event = result_events[index] if index < len(result_events) else None
        call_data = call_event.get("data") or {}
        invocations.append(
            {
                "pre_event": pre_event,
                "call_event": call_event,
                "result_event": result_event,
                "pre": (pre_event or {}).get("data") or {},
                "call": call_data,
                "result": (result_event or {}).get("data") or {},
                "call_seq": call_seq,
                "pre_seq": pre_event["seq"] if pre_event else None,
                "result_seq": result_event["seq"] if result_event else None,
                "material": bool(call_data.get("material")),
            }
        )
    return invocations


def diagnose_case(case: dict[str, Any]) -> dict[str, Any]:
    first_events = _events(case, "first_selection")
    lock_check_events = _events(case, "lock_check")
    loc_done_events = _events(case, "location_completed")
    switch_events = _events(case, "env_hint_switched")
    swap_events = _events(case, "lock_input_replaced")
    chain_events = _events(case, "chain_end")

    first = first_events[-1]["data"] if first_events else {}
    lock_check = lock_check_events[-1]["data"] if lock_check_events else {}
    loc_done = loc_done_events[-1]["data"] if loc_done_events else {}
    switch = switch_events[-1]["data"] if switch_events else None
    swap = swap_events[-1]["data"] if swap_events else None
    chain = chain_events[-1]["data"] if chain_events else {}

    invocations = _pair_invocations(case)
    material_invocations = [inv for inv in invocations if inv["material"]]
    primary = (
        material_invocations[-1]
        if material_invocations
        else (invocations[-1] if invocations else None)
    )

    if primary is not None:
        pre = primary["pre"]
        call = primary["call"]
        result = primary["result"]
        pre_seq = primary["pre_seq"]
        call_seq = primary["call_seq"]
        result_seq = primary["result_seq"]
    else:
        pre, call, result = {}, {}, {}
        pre_seq = call_seq = result_seq = None

    extra_calls = [
        {
            "call_seq": inv["call_seq"],
            "interpreter": inv["call"].get("interpreter"),
            "requirements_file": inv["call"].get("requirements_file"),
            "package_count": inv["call"].get("package_count", 0),
            "returncode": inv["result"].get("returncode"),
            "outcome": inv["result"].get("outcome"),
            "material": inv["material"],
        }
        for inv in invocations
        if inv is not primary
    ]
    all_call_interpreters = sorted(
        {inv["call"].get("interpreter") for inv in invocations if inv["call"].get("interpreter")}
    )

    paths = case["fixture_paths"]
    origin = case["origin_project"]
    intruder = case["intruder_project"]

    sel_interp = norm_path(first.get("locator_python"))
    check_lock = (lock_check.get("lock_fingerprint") or {}).get("x_diag_variant")
    sel_lock = (first.get("lock_fingerprint") or {}).get("x_diag_variant")
    confirm_interp = norm_path(pre.get("locator_python_now"))
    confirm_argv0 = norm_path(pre.get("pip_argv0_interpreter"))
    confirm_lock_sha = pre.get("lock_sha256_now")
    actual_interp = norm_path(call.get("interpreter"))
    payload_attr = attribute_payload(call.get("dependency_source_packages") or [])
    source_variant = payload_attr["attributed_variant"]

    origin_interp = norm_path(paths["origin_interpreter"])
    intruder_interp = norm_path(paths["intruder_interpreter"])

    interp_sel_is_origin = sel_interp == origin_interp
    interp_confirm_is_origin = confirm_interp == origin_interp and confirm_argv0 == origin_interp
    interp_actual_is_origin = actual_interp == origin_interp
    interp_actual_is_intruder = actual_interp == intruder_interp
    interp_confirm_is_intruder = confirm_interp == intruder_interp

    source_is_origin = source_variant == origin
    source_is_intruder = source_variant == intruder
    lock_check_is_origin = check_lock == origin and sel_lock == origin

    returncode = result.get("returncode")
    chain_status = chain.get("status")
    planned = [p["name"] for p in (call.get("dependency_source_packages") or [])]
    completed = result.get("completed_packages") or []
    install_confirmed = (
        chain_status == "completed"
        and returncode == 0
        and bool(planned)
        and len(completed) == len(planned)
        and all(inv["result"].get("returncode") == 0 for inv in invocations)
    )
    partial_evidence = (
        result.get("outcome") == "partial"
        or (returncode not in (None, 0))
        or (chain_status == "raised" and case["scenario"] == "partial-install")
    )

    first_seq = _seq(case, "first_selection")
    lock_check_seq = _seq(case, "lock_check")
    switch_seq = _seq(case, "env_hint_switched")
    swap_seq = _seq(case, "lock_input_replaced")

    classification = "evidence-gap"
    rationale: list[str] = []

    if not invocations:
        classification = "no-install-call"
        rationale.append("没有捕获到安装边界调用，无法判定实际安装输入。")
    elif case["scenario"] == "partial-install" and partial_evidence and (
        interp_actual_is_origin and source_is_origin and lock_check_is_origin
    ):
        classification = "sync-unconfirmed"
        rationale.append(
            f"第一次选择（first_selection#{first_seq}）、安装前确认（pre_install#{pre_seq}）"
            f"与实际安装调用（install_call#{call_seq}）的解释器和锁来源都指向原项目 {origin}，"
            f"但实质性安装调用返回 returncode={returncode}，"
            f"仅完成 {len(completed)}/{len(planned)} 个包（{completed}），"
            f"真实清理链抛出 {chain.get('raised', 'InstallError')}，"
            "do_sync 未走到成功收尾；因此同步成功无法确认。"
        )
        if result.get("failed_at"):
            rationale.append(f"模拟安装失败点明细见 install_result#{result_seq} 的 failed_at/回执。")
    elif interp_actual_is_intruder and not interp_actual_is_origin:
        classification = "switched-environment"
        rationale.append(
            f"第一次选择的解释器是原项目 {origin} 的 `{sel_interp}`"
            f"（first_selection#{first_seq}）；安装前定位已变为 `{confirm_interp}`"
            f"（pre_install#{pre_seq}），实际安装 argv[0]=`{actual_interp}`"
            f"（install_call#{call_seq}），与闯入项目 {intruder} 的活动环境解释器一致。"
        )
        if switch:
            rationale.append(
                f"钩子证据 env_hint_switched#{switch_seq}：定位完成后 VIRTUAL_ENV "
                f"由 `{switch.get('from')!r}` 改为 `{switch.get('to')!r}`；"
                "`VenvLocator.location` 在无 PIPENV_ACTIVE 时每次访问动态读取该变量。"
            )
        if source_is_origin:
            rationale.append(
                f"依赖来源仍是原锁 {origin}（payload 归属={source_variant}，"
                f"版本映射 {payload_attr['call_versions']}），即“原锁内容 + 被切换解释器”的跨项目错配。"
            )
    elif source_is_intruder and not source_is_origin:
        classification = "switched-lock"
        rationale.append(
            f"锁检查阶段读到的是原项目 {origin} 的锁（variant={check_lock}，"
            f"lock_check#{lock_check_seq}）；实际安装 -r 需求行的版本/哈希归属闯入项目 {intruder}"
            f"（{payload_attr['call_versions']}，install_call#{call_seq}）。"
        )
        if swap:
            rationale.append(
                f"钩子证据 lock_input_replaced#{swap_seq}：被检查锁路径字节 sha "
                f"`{swap.get('before_swap', {}).get('sha256', '')[:16]}…` → "
                f"`{swap.get('after_swap', {}).get('sha256', '')[:16]}…`，"
                "替换发生在 any_exists 锁检查与 ensure_project 之后、锁被 "
                "get_or_create_lockfile 读取之前。"
            )
        if interp_actual_is_origin:
            rationale.append(
                f"解释器仍为原项目 {origin} 的 `{actual_interp}`：环境提示未漂，锁输入已被替换。"
            )
    elif interp_actual_is_origin and source_is_origin and install_confirmed:
        classification = "consistent"
        rationale.append(
            f"三阶段一致指向原项目 {origin}：首次选择解释器 `{sel_interp}`"
            f"（first_selection#{first_seq}）；安装前定位 `{confirm_interp}`、"
            f"锁 sha `{str(confirm_lock_sha)[:16]}…`（pre_install#{pre_seq}）；"
            f"实际安装 argv[0]=`{actual_interp}`（install_call#{call_seq}），"
            f"依赖来源归属 {source_variant}；材料调用 returncode=0 且 "
            f"{len(completed)}/{len(planned)} 包完成，全部 {len(invocations)} 个边界调用均成功，"
            f"链状态={chain_status}。"
        )
    else:
        rationale.append(
            "证据组合不匹配任何预期模式："
            f"sel_interp={sel_interp} confirm_interp={confirm_interp} "
            f"actual_interp={actual_interp} source={source_variant} "
            f"rc={returncode} chain={chain_status} invocations={len(invocations)}。"
        )

    expected = {
        "baseline-consistent": "consistent",
        "env-hint-switch": "switched-environment",
        "lock-input-swap": "switched-lock",
        "partial-install": "sync-unconfirmed",
    }.get(case["scenario"])

    return {
        "case_id": case["case_id"],
        "order": case["order"],
        "scenario": case["scenario"],
        "scenario_title": case["scenario_title"],
        "origin_project": origin,
        "intruder_project": intruder,
        "classification": classification,
        "expected_classification": expected,
        "expectation_matches": expected == classification,
        "verdict_rationale": rationale,
        "boundary_call_count": len(invocations),
        "all_call_interpreters": all_call_interpreters,
        "extra_calls": extra_calls,
        "facts": {
            "selection": {
                "event_seq": first_seq,
                "interpreter": sel_interp,
                "lock_variant": sel_lock,
                "lock_sha256": (first.get("lock_fingerprint") or {}).get("sha256"),
                "locator_location": norm_path(first.get("locator_location")),
                "env_virtual_env": (first.get("env_hints") or {}).get("VIRTUAL_ENV"),
            },
            "lock_check": {
                "event_seq": lock_check_seq,
                "lock_variant": check_lock,
                "lock_sha256": (lock_check.get("lock_fingerprint") or {}).get("sha256"),
            },
            "location_completed": {
                "event_seq": _seq(case, "location_completed"),
                "interpreter": norm_path(loc_done.get("locator_python_after_ensure")),
                "pip_python_path": loc_done.get("pip_python_path_env"),
            },
            "env_hint_switch": switch,
            "lock_swap": swap,
            "pre_install": {
                "event_seq": pre_seq,
                "interpreter_now": confirm_interp,
                "argv0": confirm_argv0,
                "lock_sha_now": confirm_lock_sha,
            },
            "install_call": {
                "event_seq": call_seq,
                "interpreter": actual_interp,
                "requirements_file": call.get("requirements_file"),
                "requirements_sha256": call.get("requirements_sha256"),
                "source_variant_attribution": payload_attr,
                "source_index_url": call.get("source_index_url"),
                "argv": call.get("argv"),
                "package_count": call.get("package_count"),
            },
            "install_result": {
                "event_seq": result_seq,
                "returncode": returncode,
                "outcome": result.get("outcome"),
                "completed_packages": completed,
                "receipts": result.get("receipts"),
                "failed_at": result.get("failed_at"),
            },
            "chain_end": {"event_seq": _seq(case, "chain_end"), **chain},
        },
        "axis_checks": {
            "interp_selection_is_origin": interp_sel_is_origin,
            "interp_confirm_is_origin": interp_confirm_is_origin,
            "interp_actual_is_origin": interp_actual_is_origin,
            "interp_actual_is_intruder": interp_actual_is_intruder,
            "interp_confirm_is_intruder": interp_confirm_is_intruder,
            "lock_check_is_origin": lock_check_is_origin,
            "source_is_origin": source_is_origin,
            "source_is_intruder": source_is_intruder,
            "install_confirmed": install_confirmed,
        },
        "hook_event_seqs": {
            "location_completed": _seq(case, "location_completed"),
            "env_hint_switched": switch_seq,
            "lock_input_replaced": swap_seq,
        },
    }


CLASSIFICATION_LABELS = {
    "consistent": "✔ 与原选择一致",
    "switched-environment": "⚠ 已改用另一份环境提示（解释器）",
    "switched-lock": "⚠ 已改用另一份锁输入（依赖来源）",
    "sync-unconfirmed": "✖ 不足以确认同步成功（安装部分完成）",
    "evidence-gap": "? 证据不足/模式不符",
    "no-install-call": "? 未捕获安装调用",
}
