# Copyright 2026 The Sigstore Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""证据链恢复演练台的本地自检（无网络、无外部服务）。

对应任务 FB-20261204-WORK-58369 的验收点：
本地替身分别制造“签名前停止 / 日志受理后丢回执 / 完整成功”，
并验证恢复判断与事件顺序可核对、重复调用能识别已消费回执。
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

# 允许从仓库根目录直接 import recovery_lab（无论用 python -m pytest 还是 pytest）。
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from recovery_lab.demo import ARTIFACT_BYTES, main as demo_main, run_contrast_scenario, run_demo
from recovery_lab.doubles import LocalRekor
from recovery_lab.errors import EntryConflict, ReceiptResponseLost, SimulatedCrash
from recovery_lab.inspect import main as inspect_main
from recovery_lab.pipeline import (
    DECISION_COMPLETE,
    DECISION_RECOVER_LOG,
    DECISION_RESTART_FROM_SIGN,
    FaultPlan,
    RecoveryPipeline,
    diagnose,
)


@pytest.fixture
def artifact(tmp_path: Path) -> Path:
    path = tmp_path / "app-1.2.3.bin"
    path.write_bytes(ARTIFACT_BYTES)
    return path


def _counts(run_dir: Path) -> dict[str, int]:
    return {
        "signer": RecoveryPipeline(run_dir).signer.ledger.count_kind("signature_issued"),
        "rekor": LocalRekor(run_dir / "services" / "rekor").entry_count,
        "tsa": RecoveryPipeline(run_dir).tsa.ledger.count_kind("timestamp_issued"),
    }


def test_request_binding_matches_artifact_identity(tmp_path: Path, artifact: Path) -> None:
    pipe = RecoveryPipeline(tmp_path / "run")
    request = pipe.open_request(artifact)
    assert request.artifact_sha256 == hashlib.sha256(ARTIFACT_BYTES).hexdigest()
    assert (tmp_path / "run" / "client" / "requests" / request.request_id / "request.json").exists()

    # 制品被篡改后，绑定校验必须失败。
    artifact.write_bytes(ARTIFACT_BYTES + b"tampered")
    report = pipe.verify_request(request, artifact_path=artifact)
    assert not report.ok
    assert any("SHA-256" in check.name and not check.ok for check in report.checks)


def test_scenario_a_stop_before_sign_then_safe_resume(tmp_path: Path, artifact: Path) -> None:
    run_dir = tmp_path / "a"
    first = RecoveryPipeline(run_dir, fault=FaultPlan.before_sign_stop())
    request = first.open_request(artifact)

    with pytest.raises(SimulatedCrash) as exc_info:
        first.run(request)
    assert exc_info.value.point == "before_sign"

    diagnosis = diagnose(run_dir, request.request_id)
    assert diagnosis["decision_code"] == DECISION_RESTART_FROM_SIGN
    assert _counts(run_dir) == {"signer": 0, "rekor": 0, "tsa": 0}

    # 新进程接手同一 request_id 恢复。
    resume = RecoveryPipeline(run_dir)
    loaded = resume.load_request(request.request_id)
    result = resume.run(loaded)
    report = resume.verify_request(loaded, artifact_path=artifact)
    assert report.ok, [c.detail for c in report.checks if not c.ok]
    assert _counts(run_dir) == {"signer": 1, "rekor": 1, "tsa": 1}

    # 重复调用幂等：同一 bundle 哈希，服务记录不增加。
    repeat = RecoveryPipeline(run_dir)
    repeat_result = repeat.run(repeat.load_request(request.request_id))
    assert repeat_result.bundle_sha256 == result.bundle_sha256
    assert _counts(run_dir) == {"signer": 1, "rekor": 1, "tsa": 1}
    assert diagnose(run_dir, request.request_id)["decision_code"] == DECISION_COMPLETE


def test_scenario_b_log_accepted_receipt_lost_recovers_without_duplicate(
    tmp_path: Path, artifact: Path
) -> None:
    run_dir = tmp_path / "b"
    first = RecoveryPipeline(run_dir, fault=FaultPlan.log_receipt_lost())
    request = first.open_request(artifact)

    with pytest.raises(ReceiptResponseLost) as exc_info:
        first.run(request)
    assert exc_info.value.service == "rekor"

    diagnosis = diagnose(run_dir, request.request_id)
    assert diagnosis["decision_code"] == DECISION_RECOVER_LOG
    assert _counts(run_dir) == {"signer": 1, "rekor": 1, "tsa": 1}
    assert not (run_dir / "client" / "requests" / request.request_id / "rekor-receipt.json").exists()

    # 恢复：按材料指纹 retrieve 取回同一 UUID 回执。
    resume = RecoveryPipeline(run_dir)
    loaded = resume.load_request(request.request_id)
    result = resume.run(loaded)
    report = resume.verify_request(loaded, artifact_path=artifact)
    assert report.ok, [c.detail for c in report.checks if not c.ok]

    consumed = resume.consumed_receipt(request.request_id)
    assert consumed is not None
    assert consumed["source"] == "retrieve"
    assert _counts(run_dir)["rekor"] == 1

    receipt = json.loads(
        (run_dir / "client" / "requests" / request.request_id / "rekor-receipt.json").read_text()
    )
    assert receipt["uuid"] == exc_info.value.commit_ref

    # 重复调用识别已消费回执：不新增条目、bundle 哈希不变。
    repeat = RecoveryPipeline(run_dir)
    repeat_result = repeat.run(repeat.load_request(request.request_id))
    assert repeat_result.bundle_sha256 == result.bundle_sha256
    assert _counts(run_dir) == {"signer": 1, "rekor": 1, "tsa": 1}
    assert diagnose(run_dir, request.request_id)["decision_code"] == DECISION_COMPLETE


def test_rekor_duplicate_submit_converges_via_409_conflict(tmp_path: Path, artifact: Path) -> None:
    run_dir = tmp_path / "conflict"
    pipe = RecoveryPipeline(run_dir)
    request = pipe.open_request(artifact)
    material = pipe._stage_sign(request)
    signature = base64.b64decode(material["signature_b64"])
    body = pipe._build_hashedrekord_body(request, material)

    first_receipt = pipe.rekor.submit(
        request_id=request.request_id,
        artifact_sha256_hex=request.artifact_sha256,
        signature_der=signature,
        cert_pem=material["leaf_cert_pem"],
        proposed_body=body,
    )
    with pytest.raises(EntryConflict) as conflict:
        pipe.rekor.submit(
            request_id=request.request_id,
            artifact_sha256_hex=request.artifact_sha256,
            signature_der=signature,
            cert_pem=material["leaf_cert_pem"],
            proposed_body=body,
        )
    assert conflict.value.uuid == first_receipt["uuid"]
    assert pipe.rekor.get(conflict.value.uuid)["uuid"] == first_receipt["uuid"]

    # 管线的 409 分支：无 prior attempt 台账时提交撞冲突，仍消费既有回执。
    receipt = pipe._stage_log(request, material)
    assert receipt["uuid"] == first_receipt["uuid"]
    consumed = pipe.consumed_receipt(request.request_id)
    assert consumed is not None and consumed["source"] == "conflict_409_location"


def test_scenario_c_full_success_is_idempotent(tmp_path: Path, artifact: Path) -> None:
    run_dir = tmp_path / "c"
    pipe = RecoveryPipeline(run_dir)
    request = pipe.open_request(artifact)
    result = pipe.run(request)
    assert pipe.verify_request(request, artifact_path=artifact).ok

    repeat = RecoveryPipeline(run_dir)
    repeat_result = repeat.run(repeat.load_request(request.request_id))
    assert repeat_result.bundle_sha256 == result.bundle_sha256
    assert _counts(run_dir) == {"signer": 1, "rekor": 1, "tsa": 1}


def test_naive_retry_contrast_creates_duplicate_log_entries(tmp_path: Path, artifact: Path) -> None:
    scenario = run_contrast_scenario(tmp_path / "contrast")
    assert all(assertion["ok"] for assertion in scenario["assertions"])
    assert scenario["counts"]["after_naive_retry"]["rekor_entries_for_same_artifact"] == 2
    assert scenario["counts"]["after_naive_retry"]["rekor_entry_records"] == 2
    assert scenario["diagnosis_at_interruption"]["decision_code"] == DECISION_RECOVER_LOG


def test_demo_end_to_end_writes_report_and_passes(tmp_path: Path) -> None:
    out = tmp_path / "demo-out"
    summary = run_demo(out)
    assert summary["all_assertions_passed"] is True
    assert summary["all_bundle_verifications_passed"] is True
    assert (out / "REPORT.md").exists()
    assert (out / "summary.json").exists()
    for folder in [
        "01-stop-before-sign",
        "02-receipt-lost",
        "03-success",
        "04-naive-retry-contrast",
    ]:
        assert (out / folder / "EVENT_ORDER.md").exists()
        assert (out / folder / "result.json").exists()

    # CLI 入口返回 0。
    assert demo_main(["--out", str(tmp_path / "cli-out")]) == 0


def test_inspect_cli_reports_all_requests(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "inspect-demo"
    run_demo(out)
    capsys.readouterr()  # 排空 demo 自身的控制台输出
    # 场景 02 只有一个请求（恢复后为 BUNDLE_COMPLETE）；不带 request_id 输出诊断列表。
    assert inspect_main([str(out / "02-receipt-lost")]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, list) and payload[0]["decision_code"] == DECISION_COMPLETE
    # 反例场景有 R1、R2 两个请求，CLI 一次输出两条诊断。
    assert inspect_main([str(out / "04-naive-retry-contrast")]) == 0
    payloads = json.loads(capsys.readouterr().out)
    codes = {item["request_id"]: item["decision_code"] for item in payloads}
    assert len(codes) == 2
    assert DECISION_RECOVER_LOG in codes.values()
