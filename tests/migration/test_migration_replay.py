"""迁移核对包的回归测试：锁定三阶段选件剧本、回退分组与产物可追溯性。"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

import migration_check.replay as replay  # noqa: E402

T1 = replay.T1
T2 = replay.T2
T3 = replay.T3
T4 = replay.T4
A_CP312_217 = replay.A_CP312_ML217
A_CP310 = replay.A_CP310_OLDABI
A_CP311 = replay.A_CP311_ML217
A_CP312_228 = replay.A_CP312_ML228_NEW
A_CP313 = replay.A_CP313_ML228_NEW


@pytest.fixture(scope="module")
def matrix() -> dict:
    return replay.compute_all(replay.DATA_DIR)


def _selected(matrix: dict, phase: str, target_id: str) -> dict:
    return replay._target_result(matrix, phase, target_id)["selected"]


def test_all_ten_checks_pass(matrix: dict) -> None:
    assert matrix["data_validation_errors"] == []
    assert len(matrix["checks"]) == 10
    failed = [check["check_id"] for check in matrix["checks"] if not check["ok"]]
    assert failed == [], f"failed checks: {failed}"


def test_three_phase_selection_script(matrix: dict) -> None:
    # T1：只改显示名，四个阶段始终采用同一原构建件。
    for phase in ("before", "parallel", "after", "rollback"):
        assert _selected(matrix, phase, T1)["artifact_id"] == A_CP312_217

    # T2：切换前/并行仍用已补丁的 ml217；提交后改用高分但未核对的 ml228 新件。
    assert _selected(matrix, "before", T2)["artifact_id"] == A_CP312_217
    assert _selected(matrix, "parallel", T2)["artifact_id"] == A_CP312_217
    after_t2 = _selected(matrix, "after", T2)
    assert after_t2["artifact_id"] == A_CP312_228
    assert after_t2["score"] == [3, 12, 2, 29]
    assert after_t2["coverage"]["status"] == "unpatched"

    parallel_t2 = replay._target_result(matrix, "parallel", T2)
    assert A_CP312_228 in {item["artifact_id"] for item in parallel_t2["excluded"]}
    after_t2_ranked = replay._target_result(matrix, "after", T2)["ranked_candidates"]
    assert [c["artifact_id"] for c in after_t2_ranked[:2]] == [A_CP312_228, A_CP312_217]
    assert after_t2_ranked[1]["score"] == [3, 12, 2, 18]

    # T4：旧 cp310 ABI 在新目录退出支持范围，但实际采用的 cp311 件不变。
    before_t4 = replay._target_result(matrix, "before", T4)
    after_t4 = replay._target_result(matrix, "after", T4)
    assert A_CP310 in [c["artifact_id"] for c in before_t4["ranked_candidates"]]
    assert A_CP310 not in [c["artifact_id"] for c in after_t4["ranked_candidates"]]
    exclusion = next(item for item in after_t4["excluded"] if item["artifact_id"] == A_CP310)
    assert "==3.11.*" in exclusion["reason"]
    for phase in ("before", "parallel", "after", "rollback"):
        assert _selected(matrix, phase, T4)["artifact_id"] == A_CP311

    # T3：旧 ABI 目标所有阶段（含回退）都采用无补丁登记的 cp310 件。
    for phase in ("before", "parallel", "after", "rollback"):
        selected = _selected(matrix, phase, T3)
        assert selected["artifact_id"] == A_CP310
        assert selected["coverage"]["status"] == "unpatched"

    # 面向 py3.13 的新构建件不被任何目标采用。
    adopted = {
        target["selected"]["artifact_id"]
        for doc in [*matrix["phases"], matrix["rollback"]]
        for target in doc["targets"]
        if target["selected"]
    }
    assert A_CP313 not in adopted


def test_rollback_groups_are_separately_reviewable(matrix: dict) -> None:
    groups = matrix["rollback_groups"]
    assert [e["target_id"] for e in groups["restored_coverage"]] == [T2]
    assert [e["target_id"] for e in groups["still_uncovered_after_rollback"]] == [T3]
    assert {e["target_id"] for e in groups["continuously_covered"]} == {T1, T4, replay.T5, replay.T6}

    restored = groups["restored_coverage"][0]
    assert restored["rollback_artifact_id"] == A_CP312_217
    assert restored["rollback_filename"].endswith("manylinux_2_17_x86_64.whl")
    assert restored["rollback_patch_id"] == "KR-PATCH-241-01"
    assert restored["after_artifact_id"] == A_CP312_228

    uncovered = groups["still_uncovered_after_rollback"][0]
    assert uncovered["rollback_artifact_id"] == A_CP310
    assert uncovered["rollback_patch_id"] is None


def test_rollback_recomputes_before_baseline(matrix: dict) -> None:
    for target_id in (T1, T2, T3, T4, replay.T5, replay.T6):
        before = _selected(matrix, "before", target_id)
        rollback = _selected(matrix, "rollback", target_id)
        assert rollback["artifact_id"] == before["artifact_id"]
        assert rollback["score"] == before["score"]
        assert rollback["filename"] == before["filename"]


def test_written_outputs_are_traceable(tmp_path: Path, matrix: dict) -> None:
    data = replay.load_data(replay.DATA_DIR)
    paths = replay.write_outputs(matrix, tmp_path, data)

    assert paths["matrix_json"].exists()
    assert paths["rollback_json"].exists()
    assert paths["report_md"].exists()
    assert paths["rollback_md"].exists()
    assert paths["selection_csv"].exists()
    assert paths["ranking_csv"].exists()
    assert paths["verification_json"].exists()

    verification = json.loads(paths["verification_json"].read_text(encoding="utf-8"))
    assert verification["all_passed"] is True

    rollback_payload = json.loads(paths["rollback_json"].read_text(encoding="utf-8"))
    assert rollback_payload["inputs"]["manifest"].endswith("manifest-v1-old.json")
    assert rollback_payload["inputs"]["targets_catalog"].endswith("targets-v1-old.json")

    report = paths["report_md"].read_text(encoding="utf-8")
    for trace in (
        "ART-KR241-CP312-ML217",
        "ART-KR241-CP312-ML228-NEW",
        "kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl",
        "ART-KR241-CP310-OLDABI",
        "kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl",
        "C02-T1-display-only-keeps-artifact",
        "C07-rollback-review-groups",
    ):
        assert trace in report, f"report missing trace: {trace}"

    rollback_md = paths["rollback_md"].read_text(encoding="utf-8")
    assert "已恢复补丁覆盖" in rollback_md
    assert "回退后仍未覆盖补丁" in rollback_md
    assert "ART-KR241-CP312-ML217" in rollback_md
    assert "ART-KR241-CP310-OLDABI" in rollback_md

    with paths["selection_csv"].open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 24  # 3 migration phases + rollback x 6 targets
    assert {row["phase"] for row in rows} == {"before", "parallel", "after", "rollback"}


def test_cli_verify_exits_zero() -> None:
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / "migration_check" / "replay.py"), "verify"],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "ALL CHECKS PASSED" in result.stdout


def test_shell_wrapper_rollback_exits_zero() -> None:
    result = subprocess.run(
        ["bash", str(REPO_ROOT / "migration_check" / "replay.sh"), "rollback"],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "restored_coverage" in result.stdout
