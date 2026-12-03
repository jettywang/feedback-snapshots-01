"""Forensic analyzer: rebuild wheel lineage from calls, digests and moves.

Inputs (the investigation archive produced by ``orchestrate``):

* ``calls/<case>.calls.jsonl``  — repair-double invocations and per-action digests
* ``moves/<case>.moves.jsonl``  — final cibuildwheel ``move_file`` evidence
* ``cases/<case>/...``          — retained staging trees and ``wheelhouse/``
* ``RUN_MANIFEST.json``         — run manifest with file digests

Outputs:

* ``reports/lineage.json``      — machine-readable graph + check results
* ``reports/grounding.json``    — cibuildwheel source anchor verification
* ``reports/duty-report.md``    — Chinese on-call report with the verdict
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from cibw_forensics import evidence as ev
from cibw_forensics import grounding
from cibw_forensics.wheel_factory import (
    RAW_PLATFORM_TAG,
    RENAMED_PLATFORM_TAG,
    wheel_filename,
)

PACKAGE_DIR = Path(__file__).resolve().parent
INVESTIGATION_DIR = PACKAGE_DIR.parent
DEFAULT_ARCHIVE = INVESTIGATION_DIR / "archive"

RAW_BASENAME = wheel_filename("depfix", "1.4.2", "cp312", "cp312", RAW_PLATFORM_TAG)
RELEASE_BASENAME = wheel_filename("depfix", "1.4.2", "cp312", "cp312", RENAMED_PLATFORM_TAG)
CASE_RENAME = "case-rename"
CASE_CANDIDATES = "case-candidates"


def _short(sha: str | None, length: int = 16) -> str:
    return (sha or "?")[:length]


def _read_jsonl_dir(directory: Path, suffix: str) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    if not directory.exists():
        return out
    for path in sorted(directory.glob(f"*.{suffix}.jsonl")):
        case_id = path.name.split(f".{suffix}.jsonl", 1)[0]
        out[case_id] = ev.read_jsonl(path)
    return out


def build_release_chain(
    release_wheel: dict[str, Any],
    moves: list[dict[str, Any]],
    calls: list[dict[str, Any]],
    wheels_by_sha: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    chain: dict[str, Any] = {"release": release_wheel, "complete": False, "hops": []}
    move = next(
        (
            item
            for item in moves
            if item.get("dst", {}).get("sha256") == release_wheel["sha256"]
            or item.get("dst", {}).get("rel") == release_wheel["rel"]
        ),
        None,
    )
    if move is None:
        return chain
    chain["move"] = {
        "move_id": move.get("move_id"),
        "mechanism": move.get("mechanism"),
        "byte_preserved": move.get("byte_preserved"),
        "src_rel": move.get("src", {}).get("rel"),
        "dst_rel": move.get("dst", {}).get("rel"),
        "src_sha256": move.get("src", {}).get("sha256"),
        "dst_sha256": move.get("dst", {}).get("sha256"),
    }
    chain["hops"].append(
        {
            "hop": "final-move",
            "evidence": f"moves ledger {move.get('move_id')}",
            "from": move.get("src", {}).get("rel"),
            "to": move.get("dst", {}).get("rel"),
            "sha256": move.get("dst", {}).get("sha256"),
        }
    )
    src_sha = move.get("src", {}).get("sha256")
    for call in calls:
        produced = next(
            (out for out in call.get("outputs", []) if out.get("sha256") == src_sha),
            None,
        )
        if produced is None:
            continue
        input_sha = call.get("input", {}).get("sha256")
        release_case = release_wheel["rel"].split("/", 2)[1]
        same_case_preserved = [
            item
            for item in wheels_by_sha.get(input_sha, [])
            if item["rel"].startswith(f"cases/{release_case}/")
        ]
        preserved = same_case_preserved or wheels_by_sha.get(input_sha, [])
        chain["repair_call"] = {
            "call_id": call.get("call_id"),
            "mode": call.get("mode"),
            "argv": call.get("argv"),
            "input": call.get("input"),
            "produced": produced,
        }
        chain["hops"].append(
            {
                "hop": "repair-call",
                "evidence": f"calls log {call.get('call_id')} ({call.get('mode')})",
                "input_basename": call.get("input", {}).get("basename"),
                "input_sha256": input_sha,
                "output_basename": produced.get("basename"),
                "output_sha256": produced.get("sha256"),
                "rename": f"{call.get('input', {}).get('basename')} -> {produced.get('basename')}",
            }
        )
        chain["preserved_inputs"] = [
            {"rel": item["rel"], "basename": item["basename"], "sha256": item["sha256"]}
            for item in preserved
        ]
        chain["hops"].append(
            {
                "hop": "build-input-preserved",
                "evidence": "retained built_wheel/ artifact",
                "objects": chain["preserved_inputs"],
                "sha256": input_sha,
            }
        )
        chain["complete"] = bool(chain["preserved_inputs"])
        break
    return chain


def analyze_archive(archive: Path | str = DEFAULT_ARCHIVE) -> dict[str, Any]:
    archive = Path(archive)
    calls_by_case = _read_jsonl_dir(archive / "calls", "calls")
    moves_by_case = _read_jsonl_dir(archive / "moves", "moves")

    stage_events: dict[str, list[dict[str, Any]]] = {}
    stages_root = archive / "cases"
    if stages_root.exists():
        for case_dir in sorted(stages_root.iterdir()):
            stages_path = case_dir / "logs" / "stages.jsonl"
            if stages_path.exists():
                stage_events[case_dir.name] = ev.read_jsonl(stages_path)

    inventory = ev.inventory(archive)
    wheels: list[dict[str, Any]] = []
    for entry in inventory:
        if entry["basename"].endswith(".whl"):
            summary = _wheel_summary_safe(archive / entry["rel"])
            wheels.append({**entry, **summary})
    wheels_by_sha: dict[str, list[dict[str, Any]]] = {}
    for wheel in wheels:
        wheels_by_sha.setdefault(wheel["sha256"], []).append(wheel)

    grounding_report = grounding.check_grounding()
    analysis: dict[str, Any] = {
        "schema": "cibw-forensics/lineage-analysis/v1",
        "archive": str(archive),
        "grounding": {
            "anchors_total": len(grounding_report),
            "anchors_found": sum(1 for item in grounding_report if item["found"]),
            "all_found": all(item["found"] for item in grounding_report),
        },
        "cases": {},
        "collisions": [],
        "checks": [],
        "verdict": {},
    }

    case_ids = sorted(
        path.name for path in (archive / "cases").iterdir() if path.is_dir()
    ) if (archive / "cases").exists() else []

    for case_id in case_ids:
        case_dir = archive / "cases" / case_id
        case_wheels = [w for w in wheels if w["rel"].startswith(f"cases/{case_id}/")]
        release_wheels = [w for w in case_wheels if "/wheelhouse/" in f"/{w['rel']}"]
        built_wheels = [w for w in case_wheels if "/built_wheel/" in w["rel"]]
        repaired_wheels = [w for w in case_wheels if "/repaired_wheel/" in w["rel"]]

        status_path = case_dir / "wheelhouse" / "release-status.json"
        manifest_path = case_dir / "wheelhouse" / "RELEASE_MANIFEST.json"
        status = ev.read_json(status_path) if status_path.exists() else None
        release_manifest = ev.read_json(manifest_path) if manifest_path.exists() else None

        chains = [
            build_release_chain(rw, moves_by_case.get(case_id, []), calls_by_case.get(case_id, []), wheels_by_sha)
            for rw in release_wheels
        ]
        moved_shas = {
            item.get("dst", {}).get("sha256")
            for item in moves_by_case.get(case_id, [])
        }
        pending = [w for w in repaired_wheels if w["sha256"] not in moved_shas]
        other_staging = [
            entry
            for entry in inventory
            if f"cases/{case_id}/pipeline/" in entry["rel"]
            and "/repaired_wheel/" in entry["rel"]
            and not entry["basename"].endswith(".whl")
        ]

        analysis["cases"][case_id] = {
            "release_wheels": release_wheels,
            "built_wheels": built_wheels,
            "repaired_wheels": repaired_wheels,
            "pending_candidates": pending,
            "other_staging_files": other_staging,
            "release_status": status,
            "release_manifest": release_manifest,
            "calls": calls_by_case.get(case_id, []),
            "moves": moves_by_case.get(case_id, []),
            "stage_events": stage_events.get(case_id, []),
            "chains": chains,
        }

    by_basename: dict[str, list[dict[str, Any]]] = {}
    for wheel in wheels:
        by_basename.setdefault(wheel["basename"], []).append(wheel)
    for basename, occurrences in sorted(by_basename.items()):
        case_names = {occ["rel"].split("/")[1] for occ in occurrences}
        if len(case_names) > 1:
            analysis["collisions"].append(
                {
                    "basename": basename,
                    "occurrences": [
                        {
                            "case_id": occ["rel"].split("/")[1],
                            "rel": occ["rel"],
                            "sha256": occ["sha256"],
                            "size": occ["size"],
                            "wheel_tag": occ.get("wheel_tag"),
                            "location_role": _location_role(occ["rel"]),
                        }
                        for occ in occurrences
                    ],
                    "digests_distinct": len({occ["sha256"] for occ in occurrences}) > 1,
                }
            )

    analysis["verdict"] = build_verdict(analysis)
    analysis["checks"] = run_checks(analysis, archive)
    analysis["all_checks_pass"] = all(check["ok"] for check in analysis["checks"])
    return analysis


def _wheel_summary_safe(path: Path) -> dict[str, Any]:
    from cibw_forensics.wheel_factory import wheel_summary

    try:
        return wheel_summary(path)
    except Exception as exc:  # noqa: BLE001 - report integrity problems as data
        return {"zip_integrity": f"error: {exc}"}


def _location_role(rel: str) -> str:
    if "/wheelhouse/" in f"/{rel}":
        return "published-output-dir (wheelhouse)"
    if "/repaired_wheel/" in rel:
        return "repair-staging (repaired_wheel candidate)"
    if "/built_wheel/" in rel:
        return "build-staging (built_wheel raw input)"
    return "other"


def _check(checks: list[dict[str, Any]], check_id: str, title: str, ok: bool, detail: str) -> None:
    checks.append({"id": check_id, "title": title, "ok": bool(ok), "detail": detail})


def run_checks(analysis: dict[str, Any], archive: Path) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    cases = analysis["cases"]

    g = analysis["grounding"]
    _check(
        checks, "G1-grounding", "cibuildwheel 真实阶段锚点全部在冻结源码中命中",
        g["all_found"],
        f"{g['anchors_found']}/{g['anchors_total']} anchors found in the pinned cibuildwheel checkout",
    )

    for case_id in (CASE_RENAME, CASE_CANDIDATES):
        bundle = cases.get(case_id)
        if bundle is None:
            _check(checks, f"E0-{case_id}", f"{case_id} 归档目录存在", False, "case directory missing")
            continue
        calls = bundle["calls"]
        expected_outputs = 1 if case_id == CASE_RENAME else 3
        ok = len(calls) == 1 and len(calls[0].get("outputs", [])) == expected_outputs
        detail = (
            f"calls={len(calls)}, outputs={[len(c.get('outputs', [])) for c in calls]} "
            f"(expected {expected_outputs})"
        )
        _check(checks, f"E1-calls-{case_id}", f"{case_id} 修复替身调用记录完整", ok, detail)

        input_shas = {call.get("input", {}).get("sha256") for call in calls}
        preserved = any(
            wheel["sha256"] in input_shas
            for wheel in _all_wheels(analysis)
        )
        _check(
            checks, f"E2-input-{case_id}", f"{case_id} 实际交给修复的 wheel 内容在归档中可回查",
            preserved and bool(input_shas),
            f"call input sha256={[(_short(s, 24)) for s in input_shas]}; preserved artifact present={preserved}",
        )

    rename = cases.get(CASE_RENAME)
    if rename is not None:
        chains = rename["chains"]
        chain_ok = len(rename["release_wheels"]) == 1 and bool(chains) and chains[0]["complete"]
        chain_detail = ""
        if chains:
            chain = chains[0]
            chain_detail = (
                f"release={chain['release']['rel']} sha={_short(chain['release']['sha256'])}; "
                f"move={chain.get('move', {}).get('move_id')}; "
                f"call={chain.get('repair_call', {}).get('call_id')}; "
                f"preserved_inputs={[i['rel'] for i in chain.get('preserved_inputs', [])]}"
            )
        _check(checks, "A1-rename-chain", "正常改名案：发布物谱系链完整（构建输入→修复调用→选择→搬移）", chain_ok, chain_detail)

        moves = rename["moves"]
        move_ok = (
            len(moves) == 1
            and moves[0].get("byte_preserved") is True
            and moves[0].get("cibuildwheel_helper_used") is True
            and moves[0]["dst"]["rel"].endswith(RELEASE_BASENAME)
        )
        _check(
            checks, "A2-rename-move-evidence", "正常改名案：存在 cibuildwheel move_file 最终搬移证据且字节不变",
            move_ok,
            f"move records={len(moves)}; mechanism={moves[0].get('mechanism') if moves else '-'}",
        )

        raw_sha = rename["built_wheels"][0]["sha256"] if rename["built_wheels"] else None
        release_sha = rename["release_wheels"][0]["sha256"] if rename["release_wheels"] else None
        name_ok = bool(rename["release_wheels"]) and rename["release_wheels"][0]["basename"] == RELEASE_BASENAME
        digest_changed = raw_sha is not None and release_sha is not None and raw_sha != release_sha
        _check(
            checks, "A3-rename-content-identity", "正常改名案：修复发生合法 tag 改名且内容摘要随重打包变化，搬移保持摘要",
            name_ok and digest_changed,
            f"raw={RAW_BASENAME} sha={_short(raw_sha)}; released={RELEASE_BASENAME} sha={_short(release_sha)}; "
            f"rename_only_filename={not digest_changed}",
        )

    candidates = cases.get(CASE_CANDIDATES)
    if candidates is not None:
        status = candidates.get("release_status") or {}
        b_ok = (
            len(candidates["release_wheels"]) == 0
            and status.get("released") is False
            and len(candidates["moves"]) == 0
            and status.get("error_class", "").endswith("RepairStepProducedMultipleWheelsError")
        )
        _check(
            checks, "B1-candidates-no-release", "候选中止案：wheelhouse 无发布物、无搬移记录、多候选守卫触发",
            b_ok,
            f"release_wheels={len(candidates['release_wheels'])}; moves={len(candidates['moves'])}; "
            f"status.released={status.get('released')}; error={status.get('error_class')}",
        )
        b2_ok = (
            len(candidates["repaired_wheels"]) == 3
            and len(status.get("candidates_pending_review", [])) == 3
            and any(f["basename"] == "repair-diagnostics.txt" for f in candidates["other_staging_files"])
        )
        pending_names = [w["basename"] for w in candidates["pending_candidates"]]
        _check(
            checks, "B2-candidates-retained", "候选中止案：3 份候选与诊断文件留在 repaired_wheel 暂存处待复核",
            b2_ok,
            f"candidates={pending_names}; other_staging={[f['basename'] for f in candidates['other_staging_files']]}",
        )

    collision = next((c for c in analysis["collisions"] if c["basename"] == RELEASE_BASENAME), None)
    x_ok = False
    x_detail = "same-name manylinux artifact collision not found"
    if collision:
        roles = {(o["case_id"], o["location_role"]) for o in collision["occurrences"]}
        rename_release = any(
            o["case_id"] == CASE_RENAME and "published-output" in o["location_role"]
            for o in collision["occurrences"]
        )
        cand_staging = any(
            o["case_id"] == CASE_CANDIDATES and "repair-staging" in o["location_role"]
            for o in collision["occurrences"]
        )
        x_ok = collision["digests_distinct"] and rename_release and cand_staging
        x_detail = (
            f"{RELEASE_BASENAME} appears {len(collision['occurrences'])} times with distinct digests; "
            f"roles={sorted(roles)}"
        )
    _check(checks, "X1-same-name-trap", "同名制品陷阱：两案存在同名 manylinux wheel 且摘要不同，角色可区分", x_ok, x_detail)

    raw_collision = next((c for c in analysis["collisions"] if c["basename"] == RAW_BASENAME), None)
    x2_ok = bool(raw_collision and not raw_collision["digests_distinct"])
    _check(
        checks, "X2-identical-controlled-input", "对照条件：两案 build 阶段产出的原始 wheel 字节同一（同输入不同修复策略）",
        x2_ok,
        f"{RAW_BASENAME} collision={raw_collision is not None}; "
        f"digests_distinct={raw_collision['digests_distinct'] if raw_collision else '-'}",
    )

    zip_bad = [w["rel"] for w in _all_wheels(analysis) if w.get("zip_integrity") != "ok"]
    _check(checks, "Z1-zip-integrity", "全部合成 wheel 均为完整可读 ZIP", not zip_bad, f"bad={zip_bad}")

    manifest_path = archive / "RUN_MANIFEST.json"
    m_ok = False
    m_detail = "RUN_MANIFEST.json missing"
    if manifest_path.exists():
        manifest = ev.read_json(manifest_path)
        mismatches = []
        for entry in manifest.get("evidence_files", []):
            target = archive / entry["rel"]
            if not target.exists() or ev.sha256_file(target) != entry["sha256"]:
                mismatches.append(entry["rel"])
        m_ok = not mismatches
        m_detail = f"listed={len(manifest.get('evidence_files', []))}; mismatches={mismatches[:5]}"
    _check(checks, "Z2-run-manifest", "RUN_MANIFEST 证据清单与磁盘摘要一致", m_ok, m_detail)

    required_stages = ["before_all", "before_build", "build", "repair", "select"]
    for case_id in (CASE_RENAME, CASE_CANDIDATES):
        events = cases.get(case_id, {}).get("stage_events", [])
        seen_stages = {event.get("stage") for event in events}
        # The candidates run terminates at the multi-candidate selection guard,
        # so audit/test/move stages are never reached — that termination is the
        # behaviour under investigation, not a missing stage.
        case_required = required_stages + (["audit", "test"] if case_id == CASE_RENAME else [])
        missing = [stage for stage in case_required if stage not in seen_stages]
        if case_id == CASE_RENAME:
            terminal_ok = any(e.get("event") == "run-complete-released" for e in events)
        else:
            terminal_ok = any(e.get("event") == "multiple-candidates-abort" for e in events) and any(
                e.get("event") == "run-terminated-candidates-pending-review" for e in events
            )
        _check(
            checks, f"S1-stage-sequence-{case_id}", f"{case_id} 阶段序列覆盖 cibuildwheel 真实阶段",
            not missing and terminal_ok,
            f"stages_seen={sorted(s for s in seen_stages if s)}; missing={missing}; terminal_ok={terminal_ok}",
        )

    verdict = analysis.get("verdict", {})
    released = verdict.get("released_object") or {}
    d1_ok = (
        bool(released.get("rel") and released.get("chain_complete") and released.get("ancestor_input_rel"))
        and bool(verdict.get("pending_materials"))
        and bool(verdict.get("same_name_lookalike"))
    )
    _check(
        checks, "D1-verdict", "裁决结论同时指出真正发布祖先与待复核材料",
        d1_ok,
        json.dumps(verdict, ensure_ascii=False)[:500],
    )
    return checks


def _all_wheels(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    wheels: list[dict[str, Any]] = []
    for bundle in analysis["cases"].values():
        wheels.extend(bundle["release_wheels"])
        wheels.extend(bundle["built_wheels"])
        wheels.extend(bundle["repaired_wheels"])
    return wheels


def build_verdict(analysis: dict[str, Any]) -> dict[str, Any]:
    rename = analysis["cases"].get(CASE_RENAME, {})
    candidates = analysis["cases"].get(CASE_CANDIDATES, {})
    chain = rename.get("chains", [{}])[0] if rename.get("chains") else {}
    release = rename.get("release_wheels", [None])[0]
    same_name_candidate = None
    for wheel in candidates.get("pending_candidates", []):
        if wheel["basename"] == RELEASE_BASENAME:
            same_name_candidate = wheel
    return {
        "released_case": CASE_RENAME,
        "released_object": {
            "rel": release["rel"] if release else None,
            "basename": release["basename"] if release else None,
            "sha256": release["sha256"] if release else None,
            "ancestor_input_rel": (
                chain.get("preserved_inputs", [{}])[0].get("rel") if chain.get("preserved_inputs") else None
            ),
            "ancestor_input_sha256": chain.get("repair_call", {}).get("input", {}).get("sha256"),
            "move_id": chain.get("move", {}).get("move_id"),
            "chain_complete": chain.get("complete", False),
        },
        "pending_case": CASE_CANDIDATES,
        "pending_materials": [
            {"rel": w["rel"], "basename": w["basename"], "sha256": w["sha256"]}
            for w in candidates.get("pending_candidates", [])
        ],
        "same_name_lookalike": (
            {
                "rel": same_name_candidate["rel"],
                "basename": same_name_candidate["basename"],
                "sha256": same_name_candidate["sha256"],
                "must_not_be_treated_as_release": True,
            }
            if same_name_candidate
            else None
        ),
        "rule": (
            "Attribute a wheel by the call record (actual {wheel} input digest), "
            "repair output digest, and the final move ledger; filename equality across "
            "cases is not identity."
        ),
    }


def render_duty_report(analysis: dict[str, Any]) -> str:
    verdict = analysis["verdict"]
    lines: list[str] = []
    add = lines.append

    add("# cibuildwheel 修复阶段谱系调查 · 值班报告")
    add("")
    add(f"- 归档目录：`{analysis['archive']}`")
    add(f"- 生成时间(UTC)：{ev.now_iso()}")
    add(f"- 源码锚点：{analysis['grounding']['anchors_found']}/{analysis['grounding']['anchors_total']} 命中冻结的 cibuildwheel 4.3.5 源码")
    add(f"- 机器校验：{'全部通过 ✅' if analysis['all_checks_pass'] else '存在失败项 ❌'}（{len(analysis['checks'])} 项）")
    add("")
    add("## 一、裁决结论（先看这里）")
    add("")
    rel = verdict["released_object"]
    look = verdict["same_name_lookalike"]
    add(f"1. **真正发布的对象**在 `{CASE_RENAME}`：`{rel['rel']}`")
    add(f"   - 发布物 SHA-256：`{rel['sha256']}`")
    add(f"   - 它的修复前祖先（实际交给修复替身的内容）：`{rel['ancestor_input_rel']}`")
    add(f"     - 祖先 SHA-256：`{rel['ancestor_input_sha256']}`")
    add(f"   - 最终搬移证据：`{rel['move_id']}`（`moves/case-rename.moves.jsonl`，由 cibuildwheel `util.file.move_file` 执行，字节不变）")
    add(f"   - 谱系链完整：`{rel['chain_complete']}`")
    add(f"2. **只留下候选就结束**的过程在 `{CASE_CANDIDATES}`：修复替身产出 {len(verdict['pending_materials'])} 份候选后，多候选守卫 `RepairStepProducedMultipleWheelsError` 触发，**没有任何搬移、`wheelhouse/` 无发布物**。")
    if look:
        add(f"3. **同名陷阱**：候选案暂存处有一份与正式发布物**同名**的 `{look['basename']}`")
        add(f"   - 候选 SHA-256：`{look['sha256']}`（路径 `{look['rel']}`）")
        add(f"   - 正式发布 SHA-256：`{rel['sha256']}`（路径 `{rel['rel']}`）")
        add("   - 两者文件名相同但内容摘要不同；**不得按文件名把候选当作已发布 wheel**。该候选仍属待复核材料。")
    add("")
    add("> 归因规则：以「调用记录里实际 `{wheel}` 输入的摘要 → 修复动作产出摘要 → 最终 move 台账的源/目标摘要」三段证据串联；文件名只用于定位，不用于身份认定。")
    add("")

    add("## 二、cibuildwheel 真实阶段与本调查的对应")
    add("")
    add("| cibuildwheel 真实阶段（冻结源码锚点） | 本调查回放 | 落盘证据 |")
    add("| --- | --- | --- |")
    stage_map = [
        ("`before_all`（macos.py:474-481）", "每个场景执行合成 no-op hook 并记录返回码", "`cases/<case>/logs/stages.jsonl`"),
        ("`before_build`（macos.py:526-531）", "合成构建前 hook 记录", "`stages.jsonl` 的 `before_build:*`"),
        ("`Building wheel...`（macos.py:533-604；linux.py:315-383）", "`wheel_factory` 生成结构合法的确定性合成 wheel 到 `built_wheel/`", "`cases/<case>/pipeline/cp312-cp312-linux_x86_64/built_wheel/*.whl`"),
        ("`Repairing wheel...`（macos.py:611-629；linux.py:392-401）", "以真实占位符契约 `{wheel}`/`{dest_dir}` 调用只记录动作的修复替身", "`calls/<case>.calls.jsonl`（argv、环境、输入摘要、逐动作摘要）"),
        ("glob 选择（macos.py:633-636 取首个；linux.py:405-411 多份即报错）", "改名案唯一候选被选中；候选案 3 份触发 `RepairStepProducedMultipleWheelsError` 中止", "`stages.jsonl` 的 `select:*`、`wheelhouse/release-status.json`"),
        ("`Auditing wheel...`（audit.py:30；macos.py:643）", "合成回放无 audit 配置，显式记录跳过", "`stages.jsonl` 的 `audit` 事件"),
        ("`Testing wheel...`（macos.py:645-792）", "合成 wheel 不可安装，显式记录跳过", "`stages.jsonl` 的 `test` 事件"),
        ("最终搬移 `move_file(repaired_wheel, output_dir/<name>)`（macos.py:797-803；util/file.py:151-176；linux.py:508-517）", "改名案用 cibuildwheel 自带 `move_file` 搬入 `wheelhouse/` 并写搬移台账", "`moves/case-rename.moves.jsonl`、`wheelhouse/RELEASE_MANIFEST.json`"),
        ("清理 `shutil.rmtree(identifier_tmp_dir)`（macos.py:806）", "取证保留：不删除暂存树，写入 `stage-state.json` 清单与保留说明", "`pipeline/.../stage-state.json`"),
    ]
    for row in stage_map:
        add("| " + " | ".join(cell.replace("\n", " ") for cell in row) + " |")
    add("")
    add("完整 27 条源码锚点与行号见 `reports/grounding.json`。")
    add("")

    add("## 三、场景 A：正常改名修复（已发布）")
    add("")
    rename_bundle = analysis["cases"].get(CASE_RENAME, {})
    for chain in rename_bundle.get("chains", []):
        add(f"发布物：`{chain['release']['rel']}`")
        add("")
        add("| 谱系跳 | 证据 | 对象 | SHA-256（前 24 位） |")
        add("| --- | --- | --- | --- |")
        for hop in chain["hops"]:
            if hop.get("objects"):
                obj = ", ".join(item.get("rel") or item.get("basename", "") for item in hop["objects"])
            else:
                obj = hop.get("to") or hop.get("object") or hop.get("input_basename") or ""
            sha = hop.get("sha256") or hop.get("input_sha256") or ""
            add(f"| {hop['hop']} | {hop['evidence']} | `{obj}` | `{_short(sha, 24)}` |")
        add("")
        add("改名关系：`depfix-1.4.2-cp312-cp312-linux_x86_64.whl` → `depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl`（WHEEL `Tag:` 与文件名同步改写，RECORD 重封；修复前后摘要不同，搬移前后摘要相同）。")
    add("")

    add("## 四、场景 B：只留候选即结束（待复核）")
    add("")
    cand_bundle = analysis["cases"].get(CASE_CANDIDATES, {})
    status = cand_bundle.get("release_status") or {}
    add(f"- 终止原因：`{status.get('error_class')}`")
    add(f"- 说明：{status.get('error_message')}")
    add(f"- `wheelhouse/` 发布 wheel 数：{len(cand_bundle.get('release_wheels', []))}；搬移记录数：{len(cand_bundle.get('moves', []))}")
    add("")
    add("留在暂存处 `pipeline/cp312-cp312-linux_x86_64/repaired_wheel/` 的候选与文件：")
    add("")
    add("| 文件 | 角色 | SHA-256（前 24 位） |")
    add("| --- | --- | --- |")
    for wheel in cand_bundle.get("pending_candidates", []):
        add(f"| `{wheel['rel']}` | 候选 {wheel.get('candidate_id', '')} | `{_short(wheel['sha256'], 24)}` |")
    for other in cand_bundle.get("other_staging_files", []):
        add(f"| `{other['rel']}` | 替身诊断/其他文件 | `{_short(other['sha256'], 24)}` |")
    built = cand_bundle.get("built_wheels", [])
    for wheel in built:
        add(f"| `{wheel['rel']}` | 实际交给修复的原始 wheel（构建产物） | `{_short(wheel['sha256'], 24)}` |")
    add("")

    add("## 五、跨案同名制品对照")
    add("")
    add("| 同名文件 | 所在案/角色 | 路径 | SHA-256 |")
    add("| --- | --- | --- | --- |")
    for collision in analysis["collisions"]:
        for occ in collision["occurrences"]:
            add(
                f"| `{collision['basename']}` | {occ['case_id']} · {occ['location_role']} "
                f"| `{occ['rel']}` | `{occ['sha256']}` |"
            )
    add("")
    add("结论：同名的 `depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl` 在 A 案是经调用记录、修复产出与搬移台账三重绑定的**正式发布祖先**；在 B 案只是一份**未被拣选的候选**，内容摘要不同，需人工复核后再决定是否发布。")
    add("")

    add("## 六、机器校验结果")
    add("")
    add("| 检查 | 结果 | 说明 |")
    add("| --- | --- | --- |")
    for check in analysis["checks"]:
        add(f"| {check['id']} | {'PASS' if check['ok'] else 'FAIL'} | {check['detail']} |")
    add("")

    add("## 七、值班复验命令")
    add("")
    add("```sh")
    add("# 一键重建整个归档并重新裁决（在仓库根目录执行；仅用本地合成制品，无需网络）")
    add("bash repair-lineage-investigation/reproduce.sh")
    add("")
    add("# 或分步重跑分析与校验（进入调查目录）")
    add("cd repair-lineage-investigation")
    add("../.venv/bin/python -m cibw_forensics.analyze")
    add("../.venv/bin/python -m cibw_forensics.verify")
    add("")
    add("# 人工回查关键证据（JSONL 每行一条调用/搬移记录）")
    add("jq -r '[.call_id, .mode, .input.sha256, (.outputs|length)] | @tsv' archive/calls/*.calls.jsonl")
    add("jq . archive/moves/case-rename.moves.jsonl")
    add("find archive/cases -name '*.whl' -exec shasum -a 256 {} +")
    add("```")
    add("")
    return "\n".join(lines) + "\n"


def write_reports(analysis: dict[str, Any], archive: Path) -> list[Path]:
    reports_dir = archive / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    grounding_path = reports_dir / "grounding.json"
    grounding.write_grounding_report(grounding_path)
    lineage_path = reports_dir / "lineage.json"
    ev.write_json(lineage_path, analysis)
    report_path = reports_dir / "duty-report.md"
    report_path.write_text(render_duty_report(analysis), encoding="utf-8")
    return [grounding_path, lineage_path, report_path]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze the repair lineage archive and write the duty report")
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    args = parser.parse_args(argv)
    analysis = analyze_archive(args.archive)
    paths = write_reports(analysis, args.archive)
    print(f"[analyze] reports written: {[str(p) for p in paths]}")
    for check in analysis["checks"]:
        print(f"  [{'PASS' if check['ok'] else 'FAIL'}] {check['id']}: {check['title']}")
    verdict = analysis["verdict"]
    print("\n[analyze] verdict:")
    print(json.dumps(verdict, ensure_ascii=False, indent=2))
    return 0 if analysis["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
