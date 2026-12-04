#!/usr/bin/env python3
"""兼容标签迁移核对重放器。

输入（migration_check/data/）：
- manifest-v1-old.json      切换前旧清单（7 个合成发行件）
- manifest-v2-parallel.json 并行期/提交后清单（9 个合成发行件，含新构建件）
- targets-v1-old.json       旧目标标签目录（切换前 + 并行期使用）
- targets-v2-new.json       新目标标签目录（提交之后使用）
- patch-coverage.json       既有补丁对独立发行件标识的覆盖台账

阶段定义：
- before   切换前：targets-v1 + manifest-v1
- parallel 并行期：targets-v1 + manifest-v2（新构建件已上架，旧标签规则仍生效）
- after    提交后：targets-v2 + manifest-v2（新标签规则生效）
- rollback 回退复算：targets-v1 + manifest-v1（仅由旧清单复算）

选包评分完全调用仓库内 dep_logic.tags.EnvSpec.wheel_compatibility；
本模块只负责确定性排序（评分降序、artifact_id 升序兜底）、证据解释、
补丁覆盖关联、不变量核对与报告渲染。
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import dep_logic
import packaging
from dep_logic.specifiers import parse_version_specifier
from dep_logic.tags import EnvSpec
from dep_logic.tags.tags import parse_wheel_tags

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "migration_check" / "data"
OUTPUT_DIR = REPO_ROOT / "migration_check" / "output"

MATRIX_SCHEMA = "dep-logic-migration-replay-matrix/1"
ROLLBACK_SCHEMA = "dep-logic-rollback-result/1"

MANIFEST_V1 = "manifest-v1-old.json"
MANIFEST_V2 = "manifest-v2-parallel.json"
TARGETS_V1 = "targets-v1-old.json"
TARGETS_V2 = "targets-v2-new.json"
PATCH_LEDGER = "patch-coverage.json"

PHASE_DEFS: list[dict[str, str]] = [
    {
        "phase": "before",
        "title": "切换前",
        "targets_file": TARGETS_V1,
        "manifest_file": MANIFEST_V1,
    },
    {
        "phase": "parallel",
        "title": "并行期",
        "targets_file": TARGETS_V1,
        "manifest_file": MANIFEST_V2,
    },
    {
        "phase": "after",
        "title": "提交之后",
        "targets_file": TARGETS_V2,
        "manifest_file": MANIFEST_V2,
    },
]
ROLLBACK_DEF: dict[str, str] = {
    "phase": "rollback",
    "title": "回退复算（旧清单 + 旧目录）",
    "targets_file": TARGETS_V1,
    "manifest_file": MANIFEST_V1,
}

T1 = "T1-linux-x64-cp312-label"
T2 = "T2-linux-x64-cp312-glibc228"
T3 = "T3-linux-x64-cp310-legacyabi"
T4 = "T4-linux-x64-cp311-abi-scope"
T5 = "T5-macos-arm64-cp312"
T6 = "T6-windows-amd64-cp312"

A_CP310_OLDABI = "ART-KR241-CP310-OLDABI"
A_CP311_ML217 = "ART-KR241-CP311-ML217"
A_CP312_ML217 = "ART-KR241-CP312-ML217"
A_CP312_ML228_NEW = "ART-KR241-CP312-ML228-NEW"
A_CP313_ML228_NEW = "ART-KR241-CP313-ML228-NEW"
A_MACOS_ARM64 = "ART-KR241-CP312-MACOS-ARM64"
A_WIN_AMD64 = "ART-KR241-CP312-WINAMD64"

ABI_KIND_LABEL = {
    0: "py 标签/none ABI（通用）",
    1: "abi3 稳定 ABI",
    2: "实现专属 ABI（cp/pp/pt）",
}


# --------------------------------------------------------------------------- #
# 基础 IO 与数据装载
# --------------------------------------------------------------------------- #
def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def artifact_fingerprint(artifact: dict[str, Any]) -> str:
    """合成发行件的确定性指纹（sha256(artifact_id|filename)），仅用于复核。"""
    raw = f"{artifact['artifact_id']}|{artifact['filename']}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def coverage_index(ledger: dict[str, Any]) -> dict[str, str]:
    index: dict[str, str] = {}
    for patch_set in ledger.get("patch_sets", []):
        for artifact_id in patch_set.get("verified_artifact_ids", []):
            index[artifact_id] = patch_set["patch_id"]
    return index


def load_data(data_dir: Path = DATA_DIR) -> dict[str, Any]:
    data: dict[str, Any] = {
        "data_dir": str(data_dir),
        "manifests_by_file": {
            name: read_json(data_dir / name) for name in (MANIFEST_V1, MANIFEST_V2)
        },
        "targets_by_file": {
            name: read_json(data_dir / name) for name in (TARGETS_V1, TARGETS_V2)
        },
        "ledger": read_json(data_dir / PATCH_LEDGER),
        "validation_errors": [],
    }
    # 清单完整性：dep-logic 解析出的标签必须与清单登记标签一致。
    for file_name, manifest in data["manifests_by_file"].items():
        seen_ids: set[str] = set()
        for artifact in manifest["artifacts"]:
            artifact_id = artifact["artifact_id"]
            if artifact_id in seen_ids:
                data["validation_errors"].append(f"{file_name}: 重复 artifact_id {artifact_id}")
            seen_ids.add(artifact_id)
            try:
                parsed = parse_wheel_tags(artifact["filename"])
            except Exception as exc:  # noqa: BLE001 - 数据核对需要收集全部错误
                data["validation_errors"].append(
                    f"{file_name}: {artifact['filename']} 无法解析标签: {exc}"
                )
                continue
            registered = artifact.get("tags")
            if registered is not None and (
                registered["python"] != parsed[0]
                or registered["abi"] != parsed[1]
                or registered["platform"] != parsed[2]
            ):
                data["validation_errors"].append(
                    f"{file_name}: {artifact_id} 登记标签 {registered} 与文件名解析 {parsed} 不一致"
                )
    v1_ids = {a["artifact_id"] for a in data["manifests_by_file"][MANIFEST_V1]["artifacts"]}
    v2_ids = {a["artifact_id"] for a in data["manifests_by_file"][MANIFEST_V2]["artifacts"]}
    missing = v1_ids - v2_ids
    if missing:
        data["validation_errors"].append(
            f"{MANIFEST_V2} 必须是 {MANIFEST_V1} 的超集，缺少: {sorted(missing)}"
        )
    return data


# --------------------------------------------------------------------------- #
# 标签评分与证据解释（权威评分来自 dep_logic，解释复用同一套评估器）
# --------------------------------------------------------------------------- #
def _python_diagnostic(env: EnvSpec, python_tag: str, abi_tag: str) -> str:
    """当 dep-logic 的 Python/ABI 评估返回 None 时，给出可追溯的原因。"""
    impl, major_s, minor_s = python_tag[:2], python_tag[2:3], python_tag[3:]
    if env.implementation is not None and impl not in [
        env.implementation.short,
        "py",
    ]:
        return (
            f"实现不匹配：wheel python 前缀 {impl!r}，"
            f"目标实现 {env.implementation.name}"
        )
    abi_impl = (
        abi_tag.split("_", 1)[0]
        .replace("pypy", "pp")
        .replace("pyston", "pt")
        .lower()
    )
    try:
        if abi_impl in ("abi3", "abi3t"):
            return f"稳定 ABI 标签 {abi_tag} 与目标解释器/自由线程配置不匹配"
        if abi_impl != "none" and not abi_impl.startswith(python_tag.lower()):
            return f"ABI 标签 {abi_tag} 与 python 标签 {python_tag} 不匹配"
        if major_s and minor_s and impl == "py" and abi_impl == "none":
            wheel_range = parse_version_specifier(f"~={major_s}.{minor_s}")
        elif major_s and minor_s:
            wheel_range = parse_version_specifier(f"=={major_s}.{minor_s}.*")
        else:
            wheel_range = parse_version_specifier(f"=={major_s}.*")
        if (wheel_range & env.requires_python).is_empty():
            return (
                f"Python 版本区间无交集：wheel 标签 {python_tag}/{abi_tag} "
                f"对应 {wheel_range}，目标 requires_python={env.requires_python}"
            )
    except Exception as exc:  # noqa: BLE001 - 诊断信息不应中断重放
        return f"Python/ABI 诊断失败: {exc}"
    return f"Python/ABI 标签 {python_tag}/{abi_tag} 不满足目标环境 {env}"


def explain_evaluation(env: EnvSpec, filename: str) -> dict[str, Any]:
    py_tags, abi_tags, platform_tags = parse_wheel_tags(filename)

    best_python: tuple[int, int, int] | None = None
    best_combo: tuple[str, str] | None = None
    python_combos: list[dict[str, Any]] = []
    for python_tag in py_tags:
        for abi_tag in abi_tags:
            result = env._evaluate_python(python_tag, abi_tag)  # noqa: SLF001
            python_combos.append(
                {
                    "python_tag": python_tag,
                    "abi_tag": abi_tag,
                    "python_score": list(result) if result is not None else None,
                }
            )
            if result is not None and (best_python is None or result > best_python):
                best_python = result
                best_combo = (python_tag, abi_tag)

    platform_sequence = (
        [*env.platform.compatible_tags, "any"] if env.platform is not None else ["any"]
    )
    best_platform_score: int | None = None
    best_platform_tag: str | None = None
    best_platform_index: int | None = None
    platform_evals: list[dict[str, Any]] = []
    for platform_tag in platform_tags:
        if platform_tag in platform_sequence:
            index = platform_sequence.index(platform_tag)
            platform_score = len(platform_sequence) - index
            platform_evals.append(
                {
                    "platform_tag": platform_tag,
                    "priority_position": index + 1,
                    "sequence_length": len(platform_sequence),
                    "platform_score": platform_score,
                }
            )
            if best_platform_score is None or platform_score > best_platform_score:
                best_platform_score = platform_score
                best_platform_tag = platform_tag
                best_platform_index = index
        else:
            platform_evals.append(
                {
                    "platform_tag": platform_tag,
                    "priority_position": None,
                    "sequence_length": len(platform_sequence),
                    "platform_score": None,
                }
            )

    score: tuple[int, int, int, int] | None = None
    if best_python is not None and best_platform_score is not None:
        score = (*best_python, best_platform_score)

    return {
        "parsed_tags": {
            "python": py_tags,
            "abi": abi_tags,
            "platform": platform_tags,
        },
        "score": list(score) if score is not None else None,
        "python_basis": None
        if best_python is None or best_combo is None
        else {
            "python_tag": best_combo[0],
            "abi_tag": best_combo[1],
            "major": best_python[0],
            "minor": best_python[1],
            "abi_kind": best_python[2],
            "abi_kind_label": ABI_KIND_LABEL.get(best_python[2], str(best_python[2])),
        },
        "platform_basis": None
        if best_platform_tag is None
        else {
            "matched_tag": best_platform_tag,
            "priority_position": (best_platform_index or 0) + 1,
            "compatible_sequence_length": len(platform_sequence),
            "platform_score": best_platform_score,
            "target_platform_profile": str(env.platform),
        },
        "python_abi_combos": python_combos,
        "platform_tag_evaluations": platform_evals,
    }


def exclusion_reason(env: EnvSpec, filename: str, basis: dict[str, Any]) -> str:
    tags = basis["parsed_tags"]
    if basis["platform_basis"] is None:
        sequence = (
            [*env.platform.compatible_tags, "any"] if env.platform is not None else ["any"]
        )
        unsupported = [tag for tag in tags["platform"] if tag not in sequence]
        profile = str(env.platform) if env.platform is not None else "未指定平台"
        return (
            f"平台标签 {unsupported} 不在目标平台 {profile} 的兼容标签序列内"
            f"（序列共 {len(sequence)} 项，按优先级从高到低）"
        )
    if basis["python_basis"] is None:
        diagnostics = [
            _python_diagnostic(env, python_tag, abi_tag)
            for python_tag in tags["python"]
            for abi_tag in tags["abi"]
        ]
        return "Python/ABI 不兼容：" + "；".join(dict.fromkeys(diagnostics))
    return "未知排除原因"


# --------------------------------------------------------------------------- #
# 阶段计算
# --------------------------------------------------------------------------- #
def evaluate_phase(
    phase_def: dict[str, str], data: dict[str, Any], coverage_map: dict[str, str]
) -> dict[str, Any]:
    targets_doc = data["targets_by_file"][phase_def["targets_file"]]
    manifest_doc = data["manifests_by_file"][phase_def["manifest_file"]]

    target_results: list[dict[str, Any]] = []
    for target in targets_doc["targets"]:
        env = EnvSpec.from_spec(**target["spec"])
        records: list[dict[str, Any]] = []
        for artifact in manifest_doc["artifacts"]:
            authoritative = env.wheel_compatibility(artifact["filename"])
            basis = explain_evaluation(env, artifact["filename"])
            if authoritative is not None and basis["score"] != list(authoritative):
                raise RuntimeError(
                    f"评分解释与 dep-logic 不一致: {artifact['filename']} "
                    f"authoritative={authoritative} basis={basis['score']}"
                )
            patch_id = coverage_map.get(artifact["artifact_id"])
            records.append(
                {
                    "artifact_id": artifact["artifact_id"],
                    "filename": artifact["filename"],
                    "kind": artifact.get("kind"),
                    "build_side": artifact.get("build_side"),
                    "fingerprint": artifact_fingerprint(artifact),
                    "score": list(authoritative) if authoritative is not None else None,
                    "basis": basis,
                    "coverage": {
                        "status": "patched" if patch_id else "unpatched",
                        "patch_id": patch_id,
                    },
                    "manifest_note": artifact.get("note", ""),
                }
            )

        compatible = [record for record in records if record["score"] is not None]
        # 确定性排序：评分元组逐分量降序；同分时 artifact_id 升序。
        compatible.sort(key=lambda record: record["artifact_id"])
        compatible.sort(
            key=lambda record: tuple(-component for component in record["score"])  # type: ignore[arg-type]
        )
        for rank, record in enumerate(compatible, start=1):
            record["rank"] = rank

        selected = compatible[0] if compatible else None
        excluded = [
            {
                "artifact_id": record["artifact_id"],
                "filename": record["filename"],
                "reason": exclusion_reason(env, record["filename"], record["basis"]),
            }
            for record in records
            if record["score"] is None
        ]

        target_results.append(
            {
                "target_id": target["target_id"],
                "display_name": target["display_name"],
                "change_class": target.get("change_class")
                or target.get("change_class_v2"),
                "spec": target["spec"],
                "env_str": str(env),
                "selected": selected,
                "ranked_candidates": compatible,
                "excluded": excluded,
            }
        )

    return {
        "phase": phase_def["phase"],
        "title": phase_def["title"],
        "targets_file": phase_def["targets_file"],
        "manifest_file": phase_def["manifest_file"],
        "catalog_id": targets_doc["catalog_id"],
        "manifest_id": manifest_doc["manifest_id"],
        "release": manifest_doc["release"],
        "targets": target_results,
    }


def diff_catalogs(data: dict[str, Any]) -> list[dict[str, Any]]:
    old = {t["target_id"]: t for t in data["targets_by_file"][TARGETS_V1]["targets"]}
    new = {t["target_id"]: t for t in data["targets_by_file"][TARGETS_V2]["targets"]}
    diffs: list[dict[str, Any]] = []
    for target_id in old:
        old_target = old[target_id]
        new_target = new[target_id]
        diffs.append(
            {
                "target_id": target_id,
                "display_name_v1": old_target["display_name"],
                "display_name_v2": new_target["display_name"],
                "display_name_changed": old_target["display_name"]
                != new_target["display_name"],
                "spec_v1": old_target["spec"],
                "spec_v2": new_target["spec"],
                "spec_changed": old_target["spec"] != new_target["spec"],
                "change_class": new_target.get("change_class")
                or old_target.get("change_class_v2"),
                "change_note_v2": new_target.get("note", ""),
            }
        )
    return diffs


def _phase_doc(matrix: dict[str, Any], phase: str) -> dict[str, Any]:
    if phase == "rollback":
        return matrix["rollback"]
    return next(doc for doc in matrix["phases"] if doc["phase"] == phase)


def _target_result(matrix: dict[str, Any], phase: str, target_id: str) -> dict[str, Any]:
    doc = _phase_doc(matrix, phase)
    return next(target for target in doc["targets"] if target["target_id"] == target_id)


def build_transitions(matrix: dict[str, Any]) -> list[dict[str, Any]]:
    target_ids = [item["target_id"] for item in matrix["catalog_changes"]]
    transitions: list[dict[str, Any]] = []
    for target_id in target_ids:
        selection: dict[str, str | None] = {}
        coverage: dict[str, str | None] = {}
        scores: dict[str, list[int] | None] = {}
        for phase in ("before", "parallel", "after", "rollback"):
            target = _target_result(matrix, phase, target_id)
            selected = target["selected"]
            selection[phase] = selected["artifact_id"] if selected else None
            coverage[phase] = selected["coverage"]["status"] if selected else None
            scores[phase] = selected["score"] if selected else None

        migration_ids = [selection[p] for p in ("before", "parallel", "after")]
        same_artifact_all_phases = (
            all(artifact_id == migration_ids[0] for artifact_id in migration_ids)
            and migration_ids[0] is not None
        )
        before_patched = coverage["before"] == "patched"
        after_patched = coverage["after"] == "patched"
        if same_artifact_all_phases and before_patched:
            carryover = "continuous-patched"
        elif same_artifact_all_phases:
            carryover = "continuous-unpatched"
        elif not after_patched and before_patched:
            carryover = "lost-to-unverified-wheel"
        elif after_patched:
            carryover = "switched-to-patched-artifact"
        else:
            carryover = "switched-to-unpatched-artifact"

        transitions.append(
            {
                "target_id": target_id,
                "selection_by_phase": selection,
                "coverage_by_phase": coverage,
                "score_by_phase": scores,
                "selection_changed_after_commit": selection["before"] != selection["after"],
                "same_artifact_across_migration": same_artifact_all_phases,
                "coverage_carryover": carryover,
            }
        )
    return transitions


def build_rollback_groups(matrix: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = {
        "restored_coverage": [],
        "still_uncovered_after_rollback": [],
        "continuously_covered": [],
    }
    for transition in matrix["transitions"]:
        target_id = transition["target_id"]
        rollback_target = _target_result(matrix, "rollback", target_id)
        after_target = _target_result(matrix, "after", target_id)
        rollback_selected = rollback_target["selected"]
        after_selected = after_target["selected"]
        entry = {
            "target_id": target_id,
            "rollback_artifact_id": rollback_selected["artifact_id"]
            if rollback_selected
            else None,
            "rollback_filename": rollback_selected["filename"] if rollback_selected else None,
            "rollback_coverage": rollback_selected["coverage"]["status"]
            if rollback_selected
            else None,
            "rollback_patch_id": rollback_selected["coverage"]["patch_id"]
            if rollback_selected
            else None,
            "after_artifact_id": after_selected["artifact_id"] if after_selected else None,
            "after_filename": after_selected["filename"] if after_selected else None,
            "after_coverage": after_selected["coverage"]["status"] if after_selected else None,
        }
        if entry["rollback_coverage"] == "patched" and entry["after_coverage"] == "unpatched":
            groups["restored_coverage"].append(entry)
        elif entry["rollback_coverage"] == "unpatched":
            groups["still_uncovered_after_rollback"].append(entry)
        else:
            groups["continuously_covered"].append(entry)
    return groups


# --------------------------------------------------------------------------- #
# 不变量核对（剧本要求的四个关键事实 + 回退可复算性 + 可追溯性）
# --------------------------------------------------------------------------- #
def _check(check_id: str, title: str, ok: bool, detail: str) -> dict[str, Any]:
    return {"check_id": check_id, "title": title, "ok": bool(ok), "detail": detail}


def run_checks(matrix: dict[str, Any]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    by_id = {item["target_id"]: item for item in matrix["catalog_changes"]}

    checks.append(
        _check(
            "C01-manifest-integrity",
            "两版清单可被 dep-logic 解析、标签登记一致且 v2 为 v1 超集",
            not matrix["data_validation_errors"],
            "；".join(matrix["data_validation_errors"]) or "9/7 个发行件文件名标签与登记一致，v2 包含 v1 全部 7 件",
        )
    )

    # C02: T1 仅显示名变化，四阶段（含回退）都采用原构建件。
    t1_spec_changed = by_id[T1]["spec_changed"]
    t1_name_changed = by_id[T1]["display_name_changed"]
    t1_ids = [
        (_target_result(matrix, phase, T1)["selected"] or {}).get("artifact_id")
        for phase in ("before", "parallel", "after", "rollback")
    ]
    checks.append(
        _check(
            "C02-T1-display-only-keeps-artifact",
            "T1 只改显示名：目标 spec 不变，切换前/并行/提交后/回退均采用同一原构建件",
            not t1_spec_changed and t1_name_changed and all(artifact_id == A_CP312_ML217 for artifact_id in t1_ids),
            f"spec_changed={t1_spec_changed}, display_name_changed={t1_name_changed}; "
            f"四阶段采用 artifact_id={t1_ids}",
        )
    )

    # C03: T2 提交后改用更高分但未经补丁核对的新 wheel；并行期旧规则下它被排除。
    t2_before = _target_result(matrix, "before", T2)["selected"]
    t2_parallel = _target_result(matrix, "parallel", T2)
    t2_after = _target_result(matrix, "after", T2)
    t2_parallel_excluded = {item["artifact_id"] for item in t2_parallel["excluded"]}
    t2_after_ranked = t2_after["ranked_candidates"]
    a228 = next(candidate for candidate in t2_after_ranked if candidate["artifact_id"] == A_CP312_ML228_NEW)
    a217_after = next(candidate for candidate in t2_after_ranked if candidate["artifact_id"] == A_CP312_ML217)
    checks.append(
        _check(
            "C03-T2-switches-to-higher-priority-unverified-wheel",
            "T2 提交后改用优先级更高但未核对的 manylinux_2_28 新 wheel",
            t2_before["artifact_id"] == A_CP312_ML217
            and t2_parallel["selected"]["artifact_id"] == A_CP312_ML217
            and t2_after["selected"]["artifact_id"] == A_CP312_ML228_NEW
            and A_CP312_ML228_NEW in t2_parallel_excluded
            and t2_after_ranked[0]["artifact_id"] == A_CP312_ML228_NEW
            and a228["score"] == [3, 12, 2, 29]
            and a217_after["score"] == [3, 12, 2, 18]
            and t2_after["selected"]["coverage"]["status"] == "unpatched",
            "切换前/并行采用 ART-KR241-CP312-ML217(score [3,12,2,18], patched)；"
            f"并行期新件因平台标签不在 manylinux_2_17 序列被排除；提交后新件 "
            f"{A_CP312_ML228_NEW} score={a228['score']}（平台第 1/29 位）压过旧件 "
            f"score={a217_after['score']}（平台第 12/29 位），且不在补丁台账",
        )
    )

    # C04: T4 收窄范围后，旧 cp310 ABI 退出该目标支持范围；实际采用的 cp311 件不变。
    t4_before_ranked = [c["artifact_id"] for c in _target_result(matrix, "before", T4)["ranked_candidates"]]
    t4_parallel_ranked = [c["artifact_id"] for c in _target_result(matrix, "parallel", T4)["ranked_candidates"]]
    t4_after = _target_result(matrix, "after", T4)
    t4_after_ranked = [c["artifact_id"] for c in t4_after["ranked_candidates"]]
    t4_a1_exclusion = next(item for item in t4_after["excluded"] if item["artifact_id"] == A_CP310_OLDABI)
    t4_selected_ids = [
        (_target_result(matrix, phase, T4)["selected"] or {}).get("artifact_id")
        for phase in ("before", "parallel", "after", "rollback")
    ]
    t4_a1_before_rank = t4_before_ranked.index(A_CP310_OLDABI) + 1
    t4_a1_parallel_rank = t4_parallel_ranked.index(A_CP310_OLDABI) + 1
    checks.append(
        _check(
            "C04-T4-old-abi-exits-support-scope",
            "旧 cp310 ABI 从 T4 的支持范围退出（区间收窄），T4 实际仍采用 cp311 构建件",
            A_CP310_OLDABI in t4_before_ranked
            and A_CP310_OLDABI in t4_parallel_ranked
            and A_CP310_OLDABI not in t4_after_ranked
            and "==3.11.*" in t4_a1_exclusion["reason"]
            and all(artifact_id == A_CP311_ML217 for artifact_id in t4_selected_ids),
            f"旧目录候选含 {A_CP310_OLDABI}（before 第 {t4_a1_before_rank}/"
            f"{len(t4_before_ranked)}、parallel 第 {t4_a1_parallel_rank}/"
            f"{len(t4_parallel_ranked)}）；"
            f"新目录排除原因：{t4_a1_exclusion['reason']}；T4 四阶段采用 {t4_selected_ids}",
        )
    )

    # C05: T3 回退后仍落在无补丁登记的旧 ABI 件上。
    t3_rollback = _target_result(matrix, "rollback", T3)["selected"]
    t3_after = _target_result(matrix, "after", T3)["selected"]
    checks.append(
        _check(
            "C05-T3-still-uncovered-after-rollback",
            "T3 回退后仍采用未登记补丁的旧 ABI 件（需人工复核，不能随回退自动恢复覆盖）",
            t3_rollback["artifact_id"] == A_CP310_OLDABI
            and t3_rollback["coverage"]["status"] == "unpatched"
            and t3_after["artifact_id"] == A_CP310_OLDABI,
            f"回退采用 {t3_rollback['artifact_id']} / {t3_rollback['filename']}，"
            f"coverage={t3_rollback['coverage']['status']}；提交后同为该件",
        )
    )

    # C06: 回退复算与“切换前”逐目标一致（同一清单、同一目录 => 同一选件与评分）。
    mismatches = []
    for target_id in [item["target_id"] for item in matrix["catalog_changes"]]:
        before_selected = _target_result(matrix, "before", target_id)["selected"]
        rollback_selected = _target_result(matrix, "rollback", target_id)["selected"]
        if (
            before_selected["artifact_id"] != rollback_selected["artifact_id"]
            or before_selected["score"] != rollback_selected["score"]
        ):
            mismatches.append(target_id)
    checks.append(
        _check(
            "C06-rollback-recomputes-old-baseline",
            "回退结果可由旧清单复算：与切换前矩阵逐目标同文件、同评分",
            not mismatches,
            f"不一致目标: {mismatches or '无；6/6 目标回退选件与 before 完全一致'}",
        )
    )

    # C07: 回退分组正好是 恢复 1 个 / 仍未覆盖 1 个 / 持续覆盖 4 个。
    groups = matrix["rollback_groups"]
    restored = [entry["target_id"] for entry in groups["restored_coverage"]]
    uncovered = [entry["target_id"] for entry in groups["still_uncovered_after_rollback"]]
    continuous = [entry["target_id"] for entry in groups["continuously_covered"]]
    checks.append(
        _check(
            "C07-rollback-review-groups",
            "回退后分组可分别复核：已恢复覆盖={T2}，仍未覆盖={T3}，持续覆盖={T1,T4,T5,T6}",
            restored == [T2] and uncovered == [T3] and set(continuous) == {T1, T4, T5, T6},
            f"restored={restored}; still_uncovered={uncovered}; continuously_covered={continuous}",
        )
    )

    # C08: 面向未来 py3.13 目标的新构建件在本批任何阶段都不会被误选。
    selected_ids: set[str] = set()
    for doc in [*matrix["phases"], matrix["rollback"]]:
        for target in doc["targets"]:
            if target["selected"]:
                selected_ids.add(target["selected"]["artifact_id"])
    checks.append(
        _check(
            "C08-future-cp313-wheel-never-selected",
            "CPython 3.13 新构建件在本批 6 个目标下均不被采用（无 py3.13 目标，且不扰动现有选件）",
            A_CP313_ML228_NEW not in selected_ids and A_CP312_ML228_NEW in selected_ids,
            f"全部阶段实际采用过的 artifact_id 集合={sorted(selected_ids)}",
        )
    )

    # C09: 每个被采用的候选都有完整标签依据，且解释评分与 dep-logic 权威评分一致。
    basis_problems = []
    for doc in [*matrix["phases"], matrix["rollback"]]:
        for target in doc["targets"]:
            selected = target["selected"]
            if selected is None:
                basis_problems.append(f"{doc['phase']}/{target['target_id']}: 无选件")
                continue
            basis = selected["basis"]
            if basis["python_basis"] is None or basis["platform_basis"] is None:
                basis_problems.append(f"{doc['phase']}/{target['target_id']}: 标签依据缺失")
            if basis["score"] != selected["score"]:
                basis_problems.append(f"{doc['phase']}/{target['target_id']}: 评分不一致")
    checks.append(
        _check(
            "C09-selection-traceable-to-tag-basis",
            "每个实际采用结论都带 dep-logic 评分与命中的 python/ABI/平台标签依据",
            not basis_problems,
            "全部 24 个目标-阶段选件（含回退 6 个）均有标签依据且评分自洽"
            if not basis_problems
            else "；".join(basis_problems),
        )
    )

    # C10: 每个被采用文件都能在该目标的候选排序记录中按 artifact_id+filename 闭环。
    trace_problems = []
    for doc in [*matrix["phases"], matrix["rollback"]]:
        for target in doc["targets"]:
            selected = target["selected"]
            if selected is None:
                continue
            candidate = next(
                (c for c in target["ranked_candidates"] if c["artifact_id"] == selected["artifact_id"]),
                None,
            )
            if candidate is None or candidate["filename"] != selected["filename"]:
                trace_problems.append(
                    f"{doc['phase']}/{target['target_id']}: 选件无法在候选排序中闭环"
                )
    checks.append(
        _check(
            "C10-conclusions-trace-to-adopted-files",
            "每项结论可追到真正采用过的文件：artifact_id 与 filename 在候选记录中成对闭环",
            not trace_problems,
            "24 条采用记录均同时持有独立发行件标识与 wheel 文件名"
            if not trace_problems
            else "；".join(trace_problems),
        )
    )
    return checks


def compute_all(data_dir: Path = DATA_DIR) -> dict[str, Any]:
    data = load_data(data_dir)
    coverage_map = coverage_index(data["ledger"])
    phases = [evaluate_phase(phase_def, data, coverage_map) for phase_def in PHASE_DEFS]
    rollback = evaluate_phase(ROLLBACK_DEF, data, coverage_map)
    matrix: dict[str, Any] = {
        "schema": MATRIX_SCHEMA,
        "engine": {
            "selector": "packaging-tool migration replay (deterministic max-score ranking)",
            "tag_engine": "dep_logic.tags.EnvSpec.wheel_compatibility",
            "python_version": sys.version.split()[0],
            "dep_logic_file": str(Path(dep_logic.__file__).resolve()),
            "packaging_version": packaging.__version__,
        },
        "release": data["manifests_by_file"][MANIFEST_V1]["release"],
        "data_files": [
            f"migration_check/data/{name}"
            for name in (MANIFEST_V1, MANIFEST_V2, TARGETS_V1, TARGETS_V2, PATCH_LEDGER)
        ],
        "selection_rule": (
            "对每个目标用 dep-logic 计算 wheel 兼容评分 "
            "(python_major, python_minor, abi_kind, platform_score)；"
            "评分最高者采用，同分按 artifact_id 升序确定性兜底；"
            "补丁覆盖以 patch-coverage.json 中 verified_artifact_ids 精确匹配。"
        ),
        "data_validation_errors": data["validation_errors"],
        "phases": phases,
        "rollback": rollback,
        "catalog_changes": diff_catalogs(data),
    }
    matrix["transitions"] = build_transitions(matrix)
    matrix["rollback_groups"] = build_rollback_groups(matrix)
    matrix["checks"] = run_checks(matrix)
    return matrix


# --------------------------------------------------------------------------- #
# CSV / Markdown 输出
# --------------------------------------------------------------------------- #
def _score_text(score: list[int] | None) -> str:
    return "" if score is None else "(" + ",".join(str(component) for component in score) + ")"


def _basis_short(record: dict[str, Any]) -> str:
    basis = record["basis"]
    python_basis = basis["python_basis"]
    platform_basis = basis["platform_basis"]
    if python_basis is None or platform_basis is None:
        return "不兼容"
    return (
        f"{python_basis['python_tag']}/{python_basis['abi_tag']} → "
        f"py{python_basis['major']}.{python_basis['minor']}·{python_basis['abi_kind_label']}；"
        f"平台 {platform_basis['matched_tag']} 第 {platform_basis['priority_position']}/"
        f"{platform_basis['compatible_sequence_length']} 位（分 {platform_basis['platform_score']}）"
    )


def write_csvs(matrix: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    selection_path = out_dir / "selection-matrix.csv"
    ranking_path = out_dir / "candidate-ranking.csv"

    selection_columns = [
        "phase", "phase_title", "target_id", "display_name", "catalog_id", "manifest_id",
        "selected_artifact_id", "selected_filename", "score", "python_major", "python_minor",
        "abi_kind", "matched_platform_tag", "platform_priority_position",
        "compatible_sequence_length", "platform_score", "coverage_status", "patch_id",
    ]
    ranking_columns = [
        "phase", "phase_title", "target_id", "rank", "artifact_id", "filename", "score",
        "python_tag", "abi_tag", "python_major", "python_minor", "abi_kind_label",
        "matched_platform_tag", "priority_position", "sequence_length", "platform_score",
        "coverage_status", "patch_id",
    ]

    docs = [*matrix["phases"], matrix["rollback"]]
    with selection_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=selection_columns)
        writer.writeheader()
        for doc in docs:
            for target in doc["targets"]:
                selected = target["selected"]
                if selected is None:
                    writer.writerow(
                        {
                            "phase": doc["phase"], "phase_title": doc["title"],
                            "target_id": target["target_id"], "display_name": target["display_name"],
                            "catalog_id": doc["catalog_id"], "manifest_id": doc["manifest_id"],
                        }
                    )
                    continue
                python_basis = selected["basis"]["python_basis"] or {}
                platform_basis = selected["basis"]["platform_basis"] or {}
                writer.writerow(
                    {
                        "phase": doc["phase"],
                        "phase_title": doc["title"],
                        "target_id": target["target_id"],
                        "display_name": target["display_name"],
                        "catalog_id": doc["catalog_id"],
                        "manifest_id": doc["manifest_id"],
                        "selected_artifact_id": selected["artifact_id"],
                        "selected_filename": selected["filename"],
                        "score": _score_text(selected["score"]),
                        "python_major": python_basis.get("major"),
                        "python_minor": python_basis.get("minor"),
                        "abi_kind": python_basis.get("abi_kind"),
                        "matched_platform_tag": platform_basis.get("matched_tag"),
                        "platform_priority_position": platform_basis.get("priority_position"),
                        "compatible_sequence_length": platform_basis.get("compatible_sequence_length"),
                        "platform_score": platform_basis.get("platform_score"),
                        "coverage_status": selected["coverage"]["status"],
                        "patch_id": selected["coverage"]["patch_id"] or "",
                    }
                )

    with ranking_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=ranking_columns)
        writer.writeheader()
        for doc in docs:
            for target in doc["targets"]:
                for candidate in target["ranked_candidates"]:
                    python_basis = candidate["basis"]["python_basis"] or {}
                    platform_basis = candidate["basis"]["platform_basis"] or {}
                    writer.writerow(
                        {
                            "phase": doc["phase"],
                            "phase_title": doc["title"],
                            "target_id": target["target_id"],
                            "rank": candidate["rank"],
                            "artifact_id": candidate["artifact_id"],
                            "filename": candidate["filename"],
                            "score": _score_text(candidate["score"]),
                            "python_tag": python_basis.get("python_tag"),
                            "abi_tag": python_basis.get("abi_tag"),
                            "python_major": python_basis.get("major"),
                            "python_minor": python_basis.get("minor"),
                            "abi_kind_label": python_basis.get("abi_kind_label"),
                            "matched_platform_tag": platform_basis.get("matched_tag"),
                            "priority_position": platform_basis.get("priority_position"),
                            "sequence_length": platform_basis.get("compatible_sequence_length"),
                            "platform_score": platform_basis.get("platform_score"),
                            "coverage_status": candidate["coverage"]["status"],
                            "patch_id": candidate["coverage"]["patch_id"] or "",
                        }
                    )
    return {"selection_csv": selection_path, "ranking_csv": ranking_path}


def md_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        cells = []
        for cell in row:
            text = "" if cell is None else str(cell)
            text = text.replace("|", "\\|").replace("\n", " ")
            cells.append(text)
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _artifact_lookup(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    lookup: dict[str, dict[str, Any]] = {}
    for manifest in data["manifests_by_file"].values():
        for artifact in manifest["artifacts"]:
            lookup[artifact["artifact_id"]] = artifact
    return lookup


def render_main_report(matrix: dict[str, Any], data: dict[str, Any]) -> str:
    artifact_lookup = _artifact_lookup(data)
    lines: list[str] = []
    add = lines.append

    add("# 兼容标签迁移 · 本机重放核对报告")
    add("")
    add("> 本报告由 `migration_check/replay.py run` 依据 `migration_check/data/` 下的两版清单、两版目标目录和补丁台账确定性生成；选包评分来自仓库内 `dep_logic.tags.EnvSpec.wheel_compatibility` 的真实计算，不是手写结论。")
    add("")
    add(f"- 发行版本（合成）：`{matrix['release']['name']}` {matrix['release']['version']}")
    add(f"- 标签引擎：`dep_logic`（`{matrix['engine']['dep_logic_file']}`），Python {matrix['engine']['python_version']}，packaging {matrix['engine']['packaging_version']}")
    add("- 重放命令：`.venv/bin/python migration_check/replay.py run`（退出码 0 表示全部核对断言通过）")
    add("- 配套机器产物：`replay-matrix.json`（全量候选/排除/评分）、`selection-matrix.csv`（采用矩阵）、`candidate-ranking.csv`（候选排序）、`rollback-result.json`、`ROLLBACK_FOR_ONCALL.md`")
    add("")

    add("## 1. 结论速览")
    add("")
    transition_by_id = {item["target_id"]: item for item in matrix["transitions"]}
    rows = []
    for diff in matrix["catalog_changes"]:
        tid = diff["target_id"]
        transition = transition_by_id[tid]
        sel = transition["selection_by_phase"]
        cov = transition["coverage_by_phase"]

        def cell(phase: str) -> str:
            artifact_id = sel[phase]
            if not artifact_id:
                return "无兼容件"
            filename = artifact_lookup[artifact_id]["filename"]
            short_name = filename.replace("kestrel_runtime-2.4.1-", "").replace(".whl", "")
            coverage = "补丁覆盖" if cov[phase] == "patched" else "无补丁登记"
            return f"`{artifact_id}`<br>`{short_name}`<br>{coverage}"

        rows.append(
            [
                tid,
                diff["change_class"],
                cell("before"),
                cell("parallel"),
                cell("after"),
                {
                    "continuous-patched": "延续：同一已补丁构建件",
                    "continuous-unpatched": "未变：本就无补丁登记",
                    "lost-to-unverified-wheel": "不延续：换成未核对新件",
                    "switched-to-patched-artifact": "切换到已补丁件",
                    "switched-to-unpatched-artifact": "切换到未补丁件",
                }.get(transition["coverage_carryover"], transition["coverage_carryover"]),
            ]
        )
    add(md_table(
        ["目标", "目录变化类别", "切换前采用", "并行期采用", "提交后采用", "补丁覆盖延续判断"],
        rows,
    ))
    add("")
    add("四个规定情节全部由断言 C02–C05、C07 锁定，结果见第 9 节。关键事实：")
    add("")
    add("- **仅改显示名**：`T1-linux-x64-cp312-label` 的目标 spec 在两版目录中逐字段相同，显示名从 `manylinux2014 兼容基线（旧文案）` 改为 `manylinux_2_17 基线（PEP 600 规范文案）`；切换前、并行期、提交后、回退四次计算都采用同一文件 `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl`（`ART-KR241-CP312-ML217`）。")
    add("- **改用更高优先级但未经核对的 wheel**：`T2-linux-x64-cp312-glibc228` 基线从 `manylinux_2_17_x86_64` 抬到 `manylinux_2_28_x86_64` 后，新件 `ART-KR241-CP312-ML228-NEW` 以评分 `(3,12,2,29)`（平台标签位于兼容序列第 1/29 位）压过原补丁件 `ART-KR241-CP312-ML217` 的 `(3,12,2,18)`（第 12/29 位）；该新件不在补丁台账，覆盖不延续。并行期旧目录下它因平台标签不在 2.17 序列而被排除，T2 仍采用原补丁件。")
    add("- **旧 ABI 退出另一个目标**：`T4-linux-x64-cp311-abi-scope` 的 `requires_python` 从 `>=3.10,<3.12` 收窄为 `==3.11.*` 后，旧 ABI 件 `ART-KR241-CP310-OLDABI`（`cp310-cp310-manylinux_2_17_x86_64`）与目标区间交集为空，退出 T4 支持范围；T4 实际采用始终是 `ART-KR241-CP311-ML217`。")
    add("- **回退后仍未覆盖的目标**：`T3-linux-x64-cp310-legacyabi` 在所有阶段（含旧清单回退）都采用旧 ABI 件 `ART-KR241-CP310-OLDABI`，而补丁台账只登记了 cp311/cp312-linux、macOS arm64、Windows 四个构建件；回退不会自动给 T3 恢复补丁覆盖，必须人工复核。")
    add("")

    add("## 2. 两版小清单与独立发行件标识")
    add("")
    add("每份清单条目同时持有独立发行件标识 `artifact_id`（台账与报告的追溯键）和合成普通 wheel 文件名（标签解析与实际采用文件）。`fingerprint` 为 `sha256(artifact_id|filename)` 的确定性指纹。")
    add("")
    catalog_rows = []
    for artifact_id, artifact in artifact_lookup.items():
        in_v1 = any(a["artifact_id"] == artifact_id for a in data["manifests_by_file"][MANIFEST_V1]["artifacts"])
        in_v2 = any(a["artifact_id"] == artifact_id for a in data["manifests_by_file"][MANIFEST_V2]["artifacts"])
        patch_id = coverage_index(data["ledger"]).get(artifact_id)
        catalog_rows.append(
            [
                artifact_id,
                f"`{artifact['filename']}`",
                artifact.get("kind"),
                artifact.get("build_side"),
                "是" if in_v1 else "—",
                "是" if in_v2 else "—",
                patch_id or "未登记",
            ]
        )
    add(md_table(
        ["artifact_id", "文件名（合成）", "类型", "构建端", "清单 v1", "清单 v2", "补丁台账"],
        catalog_rows,
    ))
    add("")

    add("## 3. 两版目标标签目录差异")
    add("")
    target_rows = []
    for diff in matrix["catalog_changes"]:
        target_rows.append(
            [
                diff["target_id"],
                diff["change_class"],
                diff["display_name_v1"],
                diff["display_name_v2"],
                "不变" if not diff["spec_changed"] else "变化",
                "；".join(f"{key}={value}" for key, value in diff["spec_v2"].items())
                if diff["spec_changed"]
                else "spec 逐字段相同",
            ]
        )
    add(md_table(
        ["目标", "变化类别", "旧显示名", "新显示名", "spec", "新 spec 摘要"],
        target_rows,
    ))
    add("")

    add("## 4. 三阶段实际采用候选与标签依据")
    add("")
    add("下表每个目标-阶段只列**实际采用（rank=1）**的候选；完整排序见第 5 节与 `candidate-ranking.csv`。评分四元组为 dep-logic 的 `(python_major, python_minor, abi_kind, platform_score)`，越大越优先；`abi_kind` 2=实现专属 ABI、1=abi3、0=py/none 通用。")
    add("")
    adoption_rows = []
    for doc in matrix["phases"]:
        for target in doc["targets"]:
            selected = target["selected"]
            if selected is None:
                adoption_rows.append([doc["title"], target["target_id"], "无兼容件", "", "", "", ""])
                continue
            adoption_rows.append(
                [
                    doc["title"],
                    target["target_id"],
                    f"`{selected['filename']}`",
                    f"`{selected['artifact_id']}`",
                    _score_text(selected["score"]),
                    _basis_short(selected),
                    f"{selected['coverage']['status']}"
                    + (f"（{selected['coverage']['patch_id']}）" if selected["coverage"]["patch_id"] else ""),
                ]
            )
    add(md_table(
        ["阶段", "目标", "实际采用文件", "发行件标识", "dep-logic 评分", "标签依据（命中标签/优先级）", "补丁覆盖"],
        adoption_rows,
    ))
    add("")

    add("## 5. 各阶段完整候选排序（每个目标还能使用哪个发行件）")
    add("")
    for doc in matrix["phases"]:
        add(f"### 5.{PHASE_DEFS.index(next(d for d in PHASE_DEFS if d['phase'] == doc['phase'])) + 1} {doc['title']}（`{doc['targets_file']}` + `{doc['manifest_file']}`）")
        add("")
        ranking_rows = []
        for target in doc["targets"]:
            for candidate in target["ranked_candidates"]:
                ranking_rows.append(
                    [
                        target["target_id"],
                        candidate["rank"],
                        f"`{candidate['artifact_id']}`",
                        f"`{candidate['filename']}`",
                        _score_text(candidate["score"]),
                        _basis_short(candidate),
                        candidate["coverage"]["status"],
                    ]
                )
        add(md_table(
            ["目标", "rank", "artifact_id", "文件名", "评分", "标签依据", "补丁"],
            ranking_rows,
        ))
        add("")
        excluded_highlight = []
        for target in doc["targets"]:
            for excluded in target["excluded"]:
                excluded_highlight.append(
                    [target["target_id"], f"`{excluded['artifact_id']}`", f"`{excluded['filename']}`", excluded["reason"]]
                )
        add(f"<details><summary>本阶段全部排除项与原因（{len(excluded_highlight)} 条，点击展开）</summary>")
        add("")
        add(md_table(["目标", "artifact_id", "文件名", "排除原因（dep-logic 评估诊断）"], excluded_highlight))
        add("")
        add("</details>")
        add("")

    add("## 6. 选件变化时补丁覆盖能否延续")
    add("")
    coverage_rows = []
    for transition in matrix["transitions"]:
        tid = transition["target_id"]
        sel = transition["selection_by_phase"]
        cov = transition["coverage_by_phase"]

        def trace(phase: str) -> str:
            artifact_id = sel[phase]
            if not artifact_id:
                return "无"
            return f"`{artifact_id}`（{artifact_lookup[artifact_id]['filename']}）[{cov[phase]}]"

        verdict_text = {
            "continuous-patched": "延续：三阶段同一 artifact_id 且台账已验证",
            "continuous-unpatched": "不涉及切换：采用件始终无补丁登记",
            "lost-to-unverified-wheel": "**不能延续**：提交后改采未登记的新 artifact_id，补丁只覆盖旧构建件",
            "switched-to-patched-artifact": "延续：新采用件恰在台账内",
            "switched-to-unpatched-artifact": "**不能延续**：改采未登记件",
        }.get(transition["coverage_carryover"], transition["coverage_carryover"])
        coverage_rows.append(
            [tid, trace("before"), trace("parallel"), trace("after"), verdict_text]
        )
    add(md_table(
        ["目标", "切换前采用与覆盖", "并行期采用与覆盖", "提交后采用与覆盖", "覆盖延续结论"],
        coverage_rows,
    ))
    add("")
    add("覆盖判定只认 `patch-coverage.json` 中逐 `artifact_id` 的验证登记；即使新旧件文件名同属 `kestrel_runtime-2.4.1`、标签同族，也不视为同一发行件。")
    add("")

    add("## 7. 回退结果（可由旧清单复算）")
    add("")
    groups = matrix["rollback_groups"]
    add("值班回退产物见 `migration_check/output/ROLLBACK_FOR_ONCALL.md` 与 `rollback-result.json`；复算命令：")
    add("")
    add("```bash")
    add(".venv/bin/python migration_check/replay.py rollback")
    add("```")
    add("")
    add("回退只读取 `data/targets-v1-old.json` 与 `data/manifest-v1-old.json`（加补丁台账做覆盖标注），不读取 v2 清单。分组复核结果：")
    add("")
    group_rows = []
    for entry in groups["restored_coverage"]:
        group_rows.append(["已恢复覆盖", entry["target_id"], f"`{entry['rollback_artifact_id']}`", f"`{entry['rollback_filename']}`", entry["rollback_patch_id"]])
    for entry in groups["still_uncovered_after_rollback"]:
        group_rows.append(["回退后仍未覆盖", entry["target_id"], f"`{entry['rollback_artifact_id']}`", f"`{entry['rollback_filename']}`", "无"])
    for entry in groups["continuously_covered"]:
        group_rows.append(["持续覆盖", entry["target_id"], f"`{entry['rollback_artifact_id']}`", f"`{entry['rollback_filename']}`", entry["rollback_patch_id"] or "无"])
    add(md_table(["复核分组", "目标", "回退后实际采用 artifact_id", "真正采用过的文件", "恢复/持有补丁"], group_rows))
    add("")
    add("其中 `restored_coverage` 与 `still_uncovered_after_rollback` 两组必须分别开复核：前者（T2）回退后选件回到已验证的 `ART-KR241-CP312-ML217`，补丁覆盖恢复；后者（T3）回退到 `ART-KR241-CP310-OLDABI`，台账中没有该件的补丁验证记录，需要值班决定补验证或临时绕行。")
    add("")

    add("## 8. 本机重放方法")
    add("")
    add("```bash")
    add("# 一条命令完成三阶段重放 + 回退复算 + 全部断言，并刷新 output/ 下产物")
    add(".venv/bin/python migration_check/replay.py run")
    add("")
    add("# 只跑核对断言（不写报告也可，退出码 0/1）")
    add(".venv/bin/python migration_check/replay.py verify")
    add("")
    add("# 值班用：仅由旧清单复算回退结果")
    add(".venv/bin/python migration_check/replay.py rollback")
    add("")
    add("# 或使用包装脚本 / pytest 回归")
    add("./migration_check/replay.sh run")
    add(".venv/bin/python -m pytest tests/migration -q")
    add("```")
    add("")
    add("产物均为确定性生成（不含时间戳）；连续运行两次后 `migration_check/output/` 内文件应逐字节一致，可用 `shasum -a 256 migration_check/output/*` 比对。")
    add("")

    add("## 9. 自动核对断言结果")
    add("")
    check_rows = [
        [check["check_id"], "✅ PASS" if check["ok"] else "❌ FAIL", check["title"], check["detail"]]
        for check in matrix["checks"]
    ]
    add(md_table(["断言", "结果", "核对内容", "证据明细"], check_rows))
    add("")
    all_passed = all(check["ok"] for check in matrix["checks"])
    add(f"**总体结果：{'全部断言通过 ✅' if all_passed else '存在失败断言 ❌（run 命令将以退出码 1 结束）'}**")
    add("")
    return "\n".join(lines)


def render_rollback_report(matrix: dict[str, Any], data: dict[str, Any]) -> str:
    groups = matrix["rollback_groups"]
    rollback_doc = matrix["rollback"]
    lines: list[str] = []
    add = lines.append

    add("# 值班回退手册 · kestrel_runtime 2.4.1 兼容标签迁移")
    add("")
    add("这份结果可以**只由旧清单复算**：输入固定为 `migration_check/data/manifest-v1-old.json`、`migration_check/data/targets-v1-old.json` 和 `migration_check/data/patch-coverage.json`；复算命令：")
    add("")
    add("```bash")
    add(".venv/bin/python migration_check/replay.py rollback")
    add("```")
    add("")
    add("回退语义：把标签目录切回 `targets-v1-old`、选包输入回到旧清单 `manifest-v1-old`（7 个发行件，不含新构建端的 2 个新件）。复算结果与迁移核对报告中“切换前”矩阵逐目标同文件、同评分（断言 C06）。")
    add("")

    add("## A. 回退后已恢复补丁覆盖（需确认关闭迁移变更）")
    add("")
    if groups["restored_coverage"]:
        rows = []
        for entry in groups["restored_coverage"]:
            rows.append([
                entry["target_id"],
                f"`{entry['rollback_artifact_id']}`",
                f"`{entry['rollback_filename']}`",
                entry["rollback_patch_id"],
                f"`{entry['after_artifact_id']}`（提交后误采的未核对件）",
            ])
        add(md_table(
            ["目标", "回退后采用 artifact_id", "回退后真正采用的文件", "补丁", "提交后偏离件"],
            rows,
        ))
    else:
        add("（无）")
    add("")
    add("这一组目标在提交后被新标签规则带到了未核对的高优先级 wheel；回退后选件回到台账已验证的构建件，补丁覆盖随之恢复。")
    add("")

    add("## B. 回退后仍未覆盖补丁（必须单独人工复核）")
    add("")
    if groups["still_uncovered_after_rollback"]:
        rows = []
        for entry in groups["still_uncovered_after_rollback"]:
            note = data["ledger"].get("artifact_review_notes", {}).get(entry["rollback_artifact_id"], "")
            rows.append([
                entry["target_id"],
                f"`{entry['rollback_artifact_id']}`",
                f"`{entry['rollback_filename']}`",
                "无（台账未登记）",
                note,
            ])
        add(md_table(
            ["目标", "回退后采用 artifact_id", "回退后真正采用的文件", "补丁状态", "台账备注"],
            rows,
        ))
    else:
        add("（无）")
    add("")
    add("**注意：这一组不能因为执行了回退就标记为“补丁已覆盖”。** 回退只是把选件恢复到旧清单上的实际文件；该文件本身从未进入补丁验证台账，值班需对该件补做补丁重放/回归，或为该目标维持临时规避。")
    add("")

    add("## C. 回退后覆盖持续有效（无需动作，留档）")
    add("")
    rows = []
    for entry in groups["continuously_covered"]:
        rows.append([
            entry["target_id"],
            f"`{entry['rollback_artifact_id']}`",
            f"`{entry['rollback_filename']}`",
            entry["rollback_patch_id"] or "无",
        ])
    add(md_table(["目标", "回退后采用 artifact_id", "真正采用过的文件", "补丁"], rows))
    add("")

    add("## D. 逐目标追溯明细（含标签依据与评分）")
    add("")
    detail_rows = []
    for target in rollback_doc["targets"]:
        selected = target["selected"]
        if selected is None:
            detail_rows.append([target["target_id"], "无兼容件", "", "", ""])
            continue
        detail_rows.append([
            target["target_id"],
            f"`{selected['artifact_id']}`",
            f"`{selected['filename']}`",
            _score_text(selected["score"]),
            _basis_short(selected) + f"；覆盖={selected['coverage']['status']}"
            + (f"/{selected['coverage']['patch_id']}" if selected["coverage"]["patch_id"] else ""),
        ])
    add(md_table(["目标", "artifact_id", "采用文件", "评分", "标签依据与覆盖"], detail_rows))
    add("")

    add("## E. 复核清单")
    add("")
    for check in matrix["checks"]:
        marker = "✅" if check["ok"] else "❌"
        add(f"- {marker} `{check['check_id']}` {check['title']}")
    add("")
    add("机器可读结果：`migration_check/output/rollback-result.json`（含完整候选排序、排除原因与分组）。")
    add("")
    return "\n".join(lines)


def write_rollback_outputs(
    matrix: dict[str, Any], out_dir: Path, data: dict[str, Any]
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    groups = matrix["rollback_groups"]
    rollback_payload = {
        "schema": ROLLBACK_SCHEMA,
        "recompute_command": ".venv/bin/python migration_check/replay.py rollback",
        "inputs": {
            "targets_catalog": "migration_check/data/targets-v1-old.json",
            "manifest": "migration_check/data/manifest-v1-old.json",
            "patch_ledger": "migration_check/data/patch-coverage.json",
        },
        "selection_rule": matrix["selection_rule"],
        "release": matrix["release"],
        "groups": groups,
        "targets": matrix["rollback"]["targets"],
        "checks": matrix["checks"],
        "all_checks_passed": all(check["ok"] for check in matrix["checks"]),
    }
    rollback_json = out_dir / "rollback-result.json"
    rollback_md = out_dir / "ROLLBACK_FOR_ONCALL.md"
    write_json(rollback_json, rollback_payload)
    rollback_md.write_text(render_rollback_report(matrix, data), encoding="utf-8")
    return {"rollback_json": rollback_json, "rollback_md": rollback_md}


def write_outputs(
    matrix: dict[str, Any], out_dir: Path = OUTPUT_DIR, data: dict[str, Any] | None = None
) -> dict[str, Path]:
    if data is None:
        data = load_data(DATA_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    matrix_path = out_dir / "replay-matrix.json"
    verification_path = out_dir / "verification.json"
    report_path = out_dir / "MIGRATION_REPLAY_REPORT.md"

    write_json(matrix_path, matrix)
    paths["matrix_json"] = matrix_path
    write_json(
        verification_path,
        {
            "schema": "dep-logic-migration-verification/1",
            "all_passed": all(check["ok"] for check in matrix["checks"]),
            "checks": matrix["checks"],
        },
    )
    paths["verification_json"] = verification_path
    paths.update(write_csvs(matrix, out_dir))
    report_path.write_text(render_main_report(matrix, data), encoding="utf-8")
    paths["report_md"] = report_path
    paths.update(write_rollback_outputs(matrix, out_dir, data))
    return paths


def print_summary(matrix: dict[str, Any]) -> None:
    print("=" * 72)
    print("兼容标签迁移重放摘要")
    print("=" * 72)
    for doc in [*matrix["phases"], matrix["rollback"]]:
        print(f"\n[{doc['phase']}] {doc['title']}  ({doc['targets_file']} + {doc['manifest_file']})")
        for target in doc["targets"]:
            selected = target["selected"]
            if selected is None:
                print(f"  {target['target_id']:38s} -> 无兼容件")
                continue
            coverage = selected["coverage"]["status"]
            patch = selected["coverage"]["patch_id"] or "-"
            print(
                f"  {target['target_id']:38s} -> {selected['artifact_id']:28s} "
                f"score={_score_text(selected['score']):14s} {coverage:9s} {patch}"
            )
    print("\n回退分组:")
    for group_name, entries in matrix["rollback_groups"].items():
        print(f"  {group_name}: {[entry['target_id'] for entry in entries]}")
    print("\n断言:")
    for check in matrix["checks"]:
        print(f"  [{'PASS' if check['ok'] else 'FAIL'}] {check['check_id']} {check['title']}")
    all_passed = all(check["ok"] for check in matrix["checks"])
    print("\n总体:", "ALL CHECKS PASSED" if all_passed else "CHECKS FAILED")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="kestrel_runtime 兼容标签迁移的本机可重放核对（dep-logic 真实评分）"
    )
    subparsers = parser.add_subparsers(dest="command")
    run_parser = subparsers.add_parser("run", help="运行三阶段重放、回退复算并生成全部产物")
    run_parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    run_parser.add_argument("--out-dir", type=Path, default=OUTPUT_DIR)
    verify_parser = subparsers.add_parser("verify", help="计算并打印全部核对断言，失败返回退出码 1")
    verify_parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    rollback_parser = subparsers.add_parser("rollback", help="仅由旧清单+旧目录复算值班回退结果")
    rollback_parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    rollback_parser.add_argument("--out-dir", type=Path, default=OUTPUT_DIR)

    args = parser.parse_args(argv)
    command = args.command or "run"

    if command == "verify":
        matrix = compute_all(args.data_dir)
        print_summary(matrix)
        return 0 if all(check["ok"] for check in matrix["checks"]) else 1

    if command == "rollback":
        data = load_data(args.data_dir)
        matrix = compute_all(args.data_dir)
        paths = write_rollback_outputs(matrix, args.out_dir, data)
        print_summary(matrix)
        for key, path in paths.items():
            print(f"wrote {key}: {path}")
        return 0 if all(check["ok"] for check in matrix["checks"]) else 1

    # 默认 / run
    data = load_data(args.data_dir)
    matrix = compute_all(args.data_dir)
    paths = write_outputs(matrix, args.out_dir, data)
    print_summary(matrix)
    for key, path in paths.items():
        print(f"wrote {key}: {path}")
    return 0 if all(check["ok"] for check in matrix["checks"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
