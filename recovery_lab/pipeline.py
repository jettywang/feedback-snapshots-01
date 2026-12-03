"""证据驱动的签发编排与恢复判断。

本模块是对 ``sigstore/sign.py`` 签发顺序的“可恢复化”参考实现：

1. 打开签发请求时就把**原制品身份（SHA-256）与请求 ID 的关联**原子落盘；
2. 每个服务阶段（签名 / 时间戳 / 日志）完成后立即持久化可确认产物，
   并向客户端追加式台账写事件；
3. 重试不是盲目重跑：每一步先查本地证据与服务端台账，能复用的回执
   （尤其 Rekor 条目）按 ``request_id`` + 材料指纹识别并登记消费；
4. bundle 用临时文件 + 原子替换落盘，随后可被独立验证器核对。

真实 sigstore-python 在进程内完成这些步骤、bundle 由调用方直接
``open("w")`` 写出（``sigstore/_cli.py:743-745``，非原子），崩溃后
内存中的签名/回执会丢失；本演练台把“该持久化什么、重试时查什么”
做成可执行、可测试的模型。
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from recovery_lab.doubles import (
    IssuedSignature,
    LocalRekor,
    LocalSigningService,
    LocalTSA,
    compute_entry_key,
)
from recovery_lab.errors import (
    EvidenceMismatch,
    EntryConflict,
    ReceiptResponseLost,
    SimulatedCrash,
)
from recovery_lab.evidence import (
    JsonlLedger,
    atomic_write_bytes,
    atomic_write_json,
    b64d,
    b64e,
    read_json,
    sha256_file,
    utc_now_iso,
)

BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle+json;version=0.3"


# ---------------------------------------------------------------------------
# 请求身份与故障计划
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SigningRequest:
    """原制品与签发请求的绑定记录（值班人关联证据的起点）。"""

    request_id: str
    artifact_name: str
    artifact_path: str
    artifact_size: int
    artifact_sha256: str
    created_at: str


@dataclass(frozen=True)
class FaultPlan:
    """故障注入计划；每个尝试对象只携带一种停止方式。"""

    stop_before_sign: bool = False
    lose_receipt_after_log_commit: bool = False

    @classmethod
    def none(cls) -> "FaultPlan":
        return cls()

    @classmethod
    def before_sign_stop(cls) -> "FaultPlan":
        return cls(stop_before_sign=True)

    @classmethod
    def log_receipt_lost(cls) -> "FaultPlan":
        return cls(lose_receipt_after_log_commit=True)


@dataclass
class BundleResult:
    """一次成功编排的产物。"""

    request_id: str
    bundle_path: Path
    bundle: dict[str, Any]
    bundle_sha256: str


@dataclass
class Check:
    """单条可核对检查。"""

    name: str
    ok: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


@dataclass
class VerifyReport:
    """独立验证报告。"""

    ok: bool
    checks: list[Check] = field(default_factory=list)
    bundle_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "bundle_sha256": self.bundle_sha256,
            "checks": [check.to_dict() for check in self.checks],
        }


# ---------------------------------------------------------------------------
# 管线
# ---------------------------------------------------------------------------


class RecoveryPipeline:
    """带持久化证据与幂等恢复能力的签发管线（本地替身）。"""

    def __init__(self, run_dir: Path | str, *, fault: FaultPlan | None = None) -> None:
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.fault = fault or FaultPlan.none()

        self.client_dir = self.run_dir / "client"
        self.requests_dir = self.client_dir / "requests"
        self.out_dir = self.run_dir / "out"
        self.requests_dir.mkdir(parents=True, exist_ok=True)
        self.out_dir.mkdir(parents=True, exist_ok=True)

        self.journal = JsonlLedger(self.client_dir / "events.jsonl")
        self.signer = LocalSigningService(self.run_dir / "services" / "signer")
        self.rekor = LocalRekor(self.run_dir / "services" / "rekor")
        self.tsa = LocalTSA(self.run_dir / "services" / "tsa")

    # -- 请求绑定 -----------------------------------------------------------

    def open_request(
        self, artifact_path: Path | str, *, request_id: str | None = None
    ) -> SigningRequest:
        """计算制品身份并持久化“制品 <-> 签发请求”关联，然后记录台账。"""
        artifact_path = Path(artifact_path).resolve()
        digest = sha256_file(artifact_path)
        request = SigningRequest(
            request_id=request_id or f"SR-{uuid.uuid4().hex[:16]}",
            artifact_name=artifact_path.name,
            artifact_path=str(artifact_path),
            artifact_size=artifact_path.stat().st_size,
            artifact_sha256=digest,
            created_at=utc_now_iso(),
        )
        request_dir = self._request_dir(request.request_id)
        request_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(request_dir / "request.json", {
            "schema": "recovery-lab/signing-request/v1",
            **request.__dict__,
        })
        self.journal.append(
            "request_opened",
            request_id=request.request_id,
            artifact_name=request.artifact_name,
            artifact_path=request.artifact_path,
            artifact_size=request.artifact_size,
            artifact_sha256=request.artifact_sha256,
        )
        self.journal.append(
            "artifact_hashed",
            request_id=request.request_id,
            artifact_sha256=request.artifact_sha256,
            algorithm="sha256",
        )
        return request

    def load_request(self, request_id: str) -> SigningRequest:
        """从磁盘重新加载请求绑定（模拟新进程接手同一请求）。"""
        data = read_json(self._request_dir(request_id) / "request.json")
        return SigningRequest(
            request_id=data["request_id"],
            artifact_name=data["artifact_name"],
            artifact_path=data["artifact_path"],
            artifact_size=data["artifact_size"],
            artifact_sha256=data["artifact_sha256"],
            created_at=data["created_at"],
        )

    def _request_dir(self, request_id: str) -> Path:
        return self.requests_dir / request_id

    # -- 主入口（幂等：可对同一请求反复调用） --------------------------------

    def run(self, request: SigningRequest) -> BundleResult:
        """执行（或恢复执行）一次完整签发，返回已落盘的 bundle 结果。"""
        material = self._stage_sign(request)
        tsa_token = self._stage_timestamp(request, material)
        receipt = self._stage_log(request, material)
        return self._stage_bundle(request, material, tsa_token, receipt)

    # -- 阶段 1：签名生成（含本地证书身份） ----------------------------------

    def _stage_sign(self, request: SigningRequest) -> dict[str, Any]:
        request_dir = self._request_dir(request.request_id)
        material_path = request_dir / "signing-material.json"

        if material_path.exists():
            material = read_json(material_path)
            self._verify_material_binding(request, material)
            self.journal.append(
                "signature_reused",
                request_id=request.request_id,
                signature_id=material["signature_id"],
                source="durable_signing_material",
            )
            return material

        if self.fault.stop_before_sign:
            self.journal.append(
                "fault_injected",
                point="before_sign",
                request_id=request.request_id,
                detail="故障计划：签名生成前停止进程",
            )
            raise SimulatedCrash(
                "before_sign",
                f"请求 {request.request_id} 已绑定制品 {request.artifact_sha256[:12]}，"
                "但尚未调用签名服务",
            )

        issued: IssuedSignature = self.signer.issue(
            request_id=request.request_id,
            artifact_sha256_hex=request.artifact_sha256,
        )
        material = issued.to_material()
        atomic_write_json(material_path, material)
        self.journal.append(
            "signature_confirmed",
            request_id=request.request_id,
            signature_id=issued.signature_id,
            artifact_sha256=request.artifact_sha256,
            source="local_signing_service",
        )
        return material

    def _verify_material_binding(
        self, request: SigningRequest, material: dict[str, Any]
    ) -> None:
        """恢复时用密码学手段确认持久化签名材料确实属于该制品与请求。"""
        if material.get("request_id") != request.request_id:
            raise EvidenceMismatch(
                f"签名材料属于请求 {material.get('request_id')}，"
                f"与当前请求 {request.request_id} 不符"
            )
        if material.get("artifact_sha256") != request.artifact_sha256:
            raise EvidenceMismatch("签名材料中的制品摘要与请求绑定不一致")
        signature_der = b64d(material["signature_b64"])
        ok, checks = self.signer.verify_issued(
            leaf_cert_pem=material["leaf_cert_pem"],
            artifact_sha256_hex=request.artifact_sha256,
            signature_der=signature_der,
            ca_cert_pem=material.get("ca_cert_pem"),
        )
        if not ok:
            raise EvidenceMismatch("持久化签名材料密码学校验失败: " + "; ".join(checks))

    # -- 阶段 2：时间服务（真实代码中 TSA 在 Rekor 之前调用） -----------------

    def _stage_timestamp(
        self, request: SigningRequest, material: dict[str, Any]
    ) -> dict[str, Any] | None:
        request_dir = self._request_dir(request.request_id)
        token_path = request_dir / "tsa-token.json"
        signature_der = b64d(material["signature_b64"])

        if token_path.exists():
            token = read_json(token_path)
            ok, checks = self.tsa.verify_token(token, signature_der)
            if not ok:
                raise EvidenceMismatch("持久化 TSA 令牌校验失败: " + "; ".join(checks))
            self.journal.append(
                "timestamp_reused",
                request_id=request.request_id,
                token_id=token["tst_info"]["serial"],
                checks=checks,
            )
            return token

        try:
            token = self.tsa.request_timestamp(
                request_id=request.request_id,
                signature_der=signature_der,
            )
        except Exception as exc:  # noqa: BLE001 - 对齐 sigstore：TSA 失败仅告警
            self.journal.append(
                "timestamp_unavailable",
                request_id=request.request_id,
                error=f"{type(exc).__name__}: {exc}",
            )
            return None

        atomic_write_json(token_path, token.token)
        self.journal.append(
            "timestamp_confirmed",
            request_id=request.request_id,
            token_id=token.token_id,
            imprint_sha256=token.imprint_sha256_hex,
        )
        return token.token

    # -- 阶段 3：透明日志提交与回执消费 --------------------------------------

    def _build_hashedrekord_body(
        self, request: SigningRequest, material: dict[str, Any]
    ) -> dict[str, Any]:
        """构造与 ``RekorClient._build_hashed_rekord_request`` 同构的请求体。"""
        return {
            "kind": "hashedrekord",
            "apiVersion": "0.0.1",
            "spec": {
                "signature": {
                    "content": material["signature_b64"],
                    "publicKey": {
                        "content": b64e(
                            x509.load_pem_x509_certificate(
                                material["leaf_cert_pem"].encode("ascii")
                            ).public_bytes(serialization.Encoding.PEM)
                        )
                    },
                },
                "data": {
                    "hash": {
                        "algorithm": "sha256",
                        "value": request.artifact_sha256,
                    }
                },
            },
        }

    def _stage_log(
        self, request: SigningRequest, material: dict[str, Any]
    ) -> dict[str, Any]:
        request_dir = self._request_dir(request.request_id)
        receipt_path = request_dir / "rekor-receipt.json"
        signature_der = b64d(material["signature_b64"])
        entry_key = compute_entry_key(
            request.artifact_sha256, signature_der, material["leaf_cert_pem"]
        )

        # 已消费过的回执：直接复用，不再触达日志服务。
        if receipt_path.exists():
            receipt = read_json(receipt_path)
            self._verify_receipt_binding(request, material, receipt)
            self.journal.append(
                "log_receipt_reused",
                request_id=request.request_id,
                entry_uuid=receipt["uuid"],
                log_index=receipt["log_index"],
                source="consumed_receipt_file",
            )
            return receipt

        events = self.journal.read_all()
        prior_attempt = any(
            event.get("request_id") == request.request_id
            and event.get("kind") in {"log_submit_started", "log_commit_unknown"}
            for event in events
        )

        # 恢复路径：上一次尝试可能已受理但丢回执，先按材料指纹查日志。
        if prior_attempt:
            found = self.rekor.retrieve(entry_key)
            if found is not None:
                self._adopt_receipt(request, material, found, source="retrieve")
                return found
            self.journal.append(
                "log_recovery_query_empty",
                request_id=request.request_id,
                entry_key=entry_key,
                detail="台账显示提交过，但日志按材料查无条目：判定提交未到达",
            )

        proposed_body = self._build_hashedrekord_body(request, material)
        self.journal.append(
            "log_submit_started",
            request_id=request.request_id,
            entry_key=entry_key,
            artifact_sha256=request.artifact_sha256,
        )
        try:
            receipt = self.rekor.submit(
                request_id=request.request_id,
                artifact_sha256_hex=request.artifact_sha256,
                signature_der=signature_der,
                cert_pem=material["leaf_cert_pem"],
                proposed_body=proposed_body,
                drop_receipt=self.fault.lose_receipt_after_log_commit,
            )
        except EntryConflict as conflict:
            # 对应 Rekor POST 409 + Location：取已有条目（client.py:157-163）。
            receipt = self.rekor.get(conflict.uuid)
            self._adopt_receipt(request, material, receipt, source="conflict_409_location")
            return receipt
        except ReceiptResponseLost as lost:
            # 服务端已提交、客户端不确定：只记录“受理未知”，绝不登记回执。
            self.journal.append(
                "log_commit_unknown",
                request_id=request.request_id,
                entry_key=entry_key,
                service_commit_ref=lost.commit_ref,
                error=str(lost),
            )
            raise

        self._adopt_receipt(request, material, receipt, source="submit")
        return receipt

    def _verify_receipt_binding(
        self,
        request: SigningRequest,
        material: dict[str, Any],
        receipt: dict[str, Any],
    ) -> None:
        ok, checks = self.rekor.verify_receipt(receipt)
        if not ok:
            raise EvidenceMismatch("日志回执密码学校验失败: " + "; ".join(checks))
        expected_key = compute_entry_key(
            request.artifact_sha256,
            b64d(material["signature_b64"]),
            material["leaf_cert_pem"],
        )
        if receipt.get("entry_key") != expected_key:
            raise EvidenceMismatch("回执材料指纹与当前签名材料不一致")
        if receipt.get("artifact_sha256") != request.artifact_sha256:
            raise EvidenceMismatch("回执绑定的制品摘要与请求不一致")
        if receipt.get("signature_b64") != material["signature_b64"]:
            raise EvidenceMismatch("回执中的签名与持久化签名材料不一致")

    def _adopt_receipt(
        self,
        request: SigningRequest,
        material: dict[str, Any],
        receipt: dict[str, Any],
        *,
        source: str,
    ) -> None:
        """核对并正式消费一条日志回执：落盘 + 登记消费关系。"""
        self._verify_receipt_binding(request, material, receipt)
        receipt_path = self._request_dir(request.request_id) / "rekor-receipt.json"
        atomic_write_json(receipt_path, receipt)
        self.journal.append(
            "log_receipt_confirmed",
            request_id=request.request_id,
            entry_uuid=receipt["uuid"],
            log_index=receipt["log_index"],
            entry_key=receipt["entry_key"],
            source=source,
        )
        # 回执消费登记：同一请求的重复调用据此识别“自己消费过的回执”。
        self.journal.append(
            "receipt_consumed",
            request_id=request.request_id,
            service="rekor",
            entry_uuid=receipt["uuid"],
            log_index=receipt["log_index"],
            entry_key=receipt["entry_key"],
            source=source,
            receipt_path=str(receipt_path),
        )

    def consumed_receipt(self, request_id: str) -> dict[str, Any] | None:
        """返回该请求已消费的 Rekor 回执登记（若有）。"""
        for event in reversed(self.journal.read_all()):
            if (
                event.get("kind") == "receipt_consumed"
                and event.get("request_id") == request_id
            ):
                return event
        return None

    # -- 阶段 4：组装并原子保存 bundle --------------------------------------

    def _stage_bundle(
        self,
        request: SigningRequest,
        material: dict[str, Any],
        tsa_token: dict[str, Any] | None,
        receipt: dict[str, Any],
    ) -> BundleResult:
        leaf_cert = x509.load_pem_x509_certificate(
            material["leaf_cert_pem"].encode("ascii")
        )
        bundle: dict[str, Any] = {
            "mediaType": BUNDLE_MEDIA_TYPE,
            "labRecovery": {
                "schema": "recovery-lab/bundle-correlation/v1",
                "request_id": request.request_id,
                "artifact_name": request.artifact_name,
                "artifact_sha256": request.artifact_sha256,
                "note": "本地替身 bundle；制品-请求关联同时持久化在 client/requests/",
            },
            "messageSignature": {
                "messageDigest": {
                    "algorithm": "SHA2_256",
                    "digest": b64e(bytes.fromhex(request.artifact_sha256)),
                },
                "signature": material["signature_b64"],
            },
            "verificationMaterial": {
                "certificate": {
                    "rawBytes": b64e(
                        leaf_cert.public_bytes(serialization.Encoding.DER)
                    )
                },
                "tlogEntries": [receipt],
                "timestampVerificationData": {
                    "rfc3161Timestamps": (
                        [{"signedTimestamp": _token_signed_b64(tsa_token)}]
                        if tsa_token is not None
                        else []
                    ),
                },
            },
        }
        bundle_path = self.out_dir / f"{request.artifact_name}.lab-bundle.json"
        atomic_write_json(bundle_path, bundle)
        digest = sha256_file(bundle_path)
        atomic_write_bytes(
            bundle_path.with_name(bundle_path.name + ".sha256"),
            (digest + "\n").encode("ascii"),
        )
        self.journal.append(
            "bundle_saved",
            request_id=request.request_id,
            bundle_path=str(bundle_path),
            bundle_sha256=digest,
            bundle_bytes=bundle_path.stat().st_size,
        )
        return BundleResult(
            request_id=request.request_id,
            bundle_path=bundle_path,
            bundle=bundle,
            bundle_sha256=digest,
        )

    # -- 独立验证 ------------------------------------------------------------

    def verify_request(
        self, request: SigningRequest, *, artifact_path: Path | str | None = None
    ) -> VerifyReport:
        """从磁盘证据独立核对整个签发结果（不依赖内存状态）。"""
        checks: list[Check] = []
        request_dir = self._request_dir(request.request_id)

        artifact = Path(artifact_path or request.artifact_path)
        if artifact.exists():
            actual_digest = sha256_file(artifact)
            checks.append(Check(
                "原制品 SHA-256 与请求绑定一致",
                actual_digest == request.artifact_sha256,
                f"artifact={artifact.name} digest={actual_digest[:16]}…",
            ))
        else:
            checks.append(Check("原制品文件存在", False, f"缺失: {artifact}"))

        bundle_events = [
            event
            for event in self.journal.read_all()
            if event.get("kind") == "bundle_saved"
            and event.get("request_id") == request.request_id
        ]
        bundle_path = (
            Path(bundle_events[-1]["bundle_path"])
            if bundle_events
            else self.out_dir / f"{request.artifact_name}.lab-bundle.json"
        )
        if not bundle_path.exists():
            return VerifyReport(False, checks + [Check("bundle 文件存在", False, str(bundle_path))])

        bundle = read_json(bundle_path)
        file_digest = sha256_file(bundle_path)
        journal_digest = bundle_events[-1].get("bundle_sha256") if bundle_events else None
        checks.append(Check(
            "bundle 文件哈希与台账 bundle_saved 一致",
            journal_digest is None or journal_digest == file_digest,
            f"sha256={file_digest[:16]}…",
        ))

        digest_b64 = bundle["messageSignature"]["messageDigest"]["digest"]
        checks.append(Check(
            "bundle 内 messageDigest 等于制品摘要",
            digest_b64 == b64e(bytes.fromhex(request.artifact_sha256)),
        ))
        checks.append(Check(
            "bundle 携带的请求关联正确",
            bundle.get("labRecovery", {}).get("request_id") == request.request_id
            and bundle["labRecovery"]["artifact_sha256"] == request.artifact_sha256,
        ))

        material_path = request_dir / "signing-material.json"
        if not material_path.exists():
            checks.append(Check("签名材料已持久化", False, str(material_path)))
            return VerifyReport(False, checks, file_digest)
        material = read_json(material_path)
        sig_der = b64d(material["signature_b64"])
        sign_ok, sign_checks = self.signer.verify_issued(
            leaf_cert_pem=material["leaf_cert_pem"],
            artifact_sha256_hex=request.artifact_sha256,
            signature_der=sig_der,
            ca_cert_pem=material.get("ca_cert_pem"),
        )
        checks.append(Check("签名/证书链密码学验证", sign_ok, "; ".join(sign_checks)))
        checks.append(Check(
            "bundle 签名与持久化签名材料一致",
            bundle["messageSignature"]["signature"] == material["signature_b64"],
        ))

        receipt_path = request_dir / "rekor-receipt.json"
        if receipt_path.exists():
            receipt = read_json(receipt_path)
            log_ok, log_checks = self.rekor.verify_receipt(receipt)
            checks.append(Check("Rekor 回执（Merkle/Checkpoint/SET）", log_ok, "; ".join(log_checks)))
            expected_key = compute_entry_key(
                request.artifact_sha256, sig_der, material["leaf_cert_pem"]
            )
            checks.append(Check(
                "日志条目绑定同一制品/签名/证书",
                receipt.get("entry_key") == expected_key
                and receipt.get("artifact_sha256") == request.artifact_sha256,
                f"uuid={receipt['uuid'][:16]}… index={receipt['log_index']}",
            ))
            embedded = bundle["verificationMaterial"]["tlogEntries"]
            checks.append(Check(
                "bundle 内嵌回执与已消费回执一致",
                len(embedded) == 1 and embedded[0]["uuid"] == receipt["uuid"],
            ))
        else:
            checks.append(Check("Rekor 回执已持久化", False, str(receipt_path)))

        token_path = request_dir / "tsa-token.json"
        if token_path.exists():
            token = read_json(token_path)
            tsa_ok, tsa_checks = self.tsa.verify_token(token, sig_der)
            checks.append(Check("TSA 时间令牌验证", tsa_ok, "; ".join(tsa_checks)))
            embedded_ts = bundle["verificationMaterial"]["timestampVerificationData"][
                "rfc3161Timestamps"
            ]
            checks.append(Check(
                "bundle 内嵌时间戳与 TSA 令牌一致",
                len(embedded_ts) == 1
                and embedded_ts[0]["signedTimestamp"] == _token_signed_b64(token),
            ))
        else:
            checks.append(Check("TSA 时间令牌（本流程允许缺失）", True, "未配置/未取得 TSA"))

        return VerifyReport(all(check.ok for check in checks), checks, file_digest)


def _token_signed_b64(token: dict[str, Any]) -> str:
    """把 TSA 令牌字典编码为 bundle 中 ``signedTimestamp`` 字段的 base64。"""
    from recovery_lab.evidence import canonical_json

    return b64e(canonical_json(token))


# ---------------------------------------------------------------------------
# 值班人恢复判断
# ---------------------------------------------------------------------------

DECISION_COMPLETE = "BUNDLE_COMPLETE"
DECISION_RECOVER_LOG = "RECOVER_LOG_RECEIPT"
DECISION_RESUME_FROM_LOG = "RESUME_FROM_LOG"
DECISION_RESTART_FROM_SIGN = "RESTART_FROM_SIGN"
DECISION_NO_REQUEST = "NO_REQUEST_BINDING"


def diagnose(run_dir: Path | str, request_id: str) -> dict[str, Any]:
    """重放本地证据 + 查询服务台账，给出重试前的恢复判断。

    这是“值班人在重试前能用什么证据判断”的可执行版本：不依赖进程内存，
    只看磁盘台账与服务端持久状态。
    """
    run_dir = Path(run_dir)
    pipeline = RecoveryPipeline(run_dir)
    request_dir = run_dir / "client" / "requests" / request_id
    evidence: list[dict[str, Any]] = []

    request_path = request_dir / "request.json"
    request: SigningRequest | None = None
    if request_path.exists():
        request = pipeline.load_request(request_id)
        artifact_ok = (
            Path(request.artifact_path).exists()
            and sha256_file(request.artifact_path) == request.artifact_sha256
        )
        evidence.append({"check": "原制品存在且 SHA-256 与请求绑定一致", "ok": artifact_ok,
                         "detail": request.artifact_sha256[:20] + "…"})
    else:
        evidence.append({"check": "请求绑定文件 request.json", "ok": False, "detail": str(request_path)})

    journal_events = [
        event for event in pipeline.journal.read_all()
        if event.get("request_id") == request_id
    ]
    kinds = [event["kind"] for event in journal_events]
    evidence.append({"check": "客户端事件台账", "ok": len(journal_events) > 0,
                     "detail": " → ".join(kinds) or "(空)"})

    material_path = request_dir / "signing-material.json"
    material: dict[str, Any] | None = None
    signature_confirmed = material_path.exists()
    if signature_confirmed and request is not None:
        material = read_json(material_path)
        try:
            pipeline._verify_material_binding(request, material)
            material_ok = True
            detail = material["signature_id"]
        except EvidenceMismatch as exc:
            material_ok = False
            detail = str(exc)
        evidence.append({"check": "签名生成已确认（持久化签名材料且验签通过）",
                         "ok": material_ok, "detail": detail})
        signer_records = [
            record for record in pipeline.signer.ledger.read_all()
            if record.get("request_id") == request_id and record.get("kind") == "signature_issued"
        ]
        evidence.append({"check": "签名服务台账有对应签发记录", "ok": len(signer_records) == 1,
                         "detail": f"{len(signer_records)} 条"})
    else:
        evidence.append({"check": "签名生成已确认", "ok": False,
                         "detail": "无 signing-material.json（签名前停止）"})

    token_path = request_dir / "tsa-token.json"
    tsa_confirmed = token_path.exists()
    evidence.append({"check": "时间服务已确认（TSA 令牌已持久化）", "ok": tsa_confirmed,
                     "detail": "tsa-token.json" if tsa_confirmed else "无令牌（该阶段可能未执行）"})

    log_started = "log_submit_started" in kinds
    log_unknown = "log_commit_unknown" in kinds
    receipt_path = request_dir / "rekor-receipt.json"
    client_receipt = receipt_path.exists() or pipeline.consumed_receipt(request_id) is not None
    evidence.append({"check": "日志提交意图已记录", "ok": log_started,
                     "detail": "log_submit_started" if log_started else "无"})
    evidence.append({"check": "出现“受理未知/回执丢失”事件", "ok": log_unknown,
                     "detail": "log_commit_unknown" if log_unknown else "无"})

    server_receipt: dict[str, Any] | None = None
    if material is not None and request is not None:
        entry_key = compute_entry_key(
            request.artifact_sha256,
            b64d(material["signature_b64"]),
            material["leaf_cert_pem"],
        )
        server_receipt = pipeline.rekor.retrieve(entry_key)
    if server_receipt is None:
        for record in pipeline.rekor.ledger.read_all():
            if (
                record.get("kind") == "entry_committed"
                and record.get("request_id") == request_id
            ):
                server_receipt = record["receipt"]
                break
    evidence.append({
        "check": "日志服务台账中可查到该请求的条目回执",
        "ok": server_receipt is not None,
        "detail": (
            f"uuid={server_receipt['uuid'][:16]}… log_index={server_receipt['log_index']}"
            if server_receipt else "查无条目（提交未被受理或未发出）"
        ),
    })

    bundle_events = [e for e in journal_events if e["kind"] == "bundle_saved"]
    bundle_exists = bool(bundle_events and Path(bundle_events[-1]["bundle_path"]).exists())
    evidence.append({"check": "完整 bundle 已原子落盘且台账有 bundle_saved",
                     "ok": bundle_exists,
                     "detail": bundle_events[-1]["bundle_path"] if bundle_events else "无 bundle_saved"})

    # 决策树：按“产物身份 → 请求关联 → 签名 → 日志回执 → bundle”的顺序核实。
    if not request_path.exists():
        code = DECISION_NO_REQUEST
        action = "没有请求绑定证据：先确认制品 SHA-256，重新打开签发请求；不要凭文件名猜测。"
    elif bundle_exists:
        code = DECISION_COMPLETE
        action = "bundle 已完整保存：运行独立验证；无需重试，直接交付并归档证据。"
    elif server_receipt is not None and not client_receipt:
        code = DECISION_RECOVER_LOG
        action = (
            "日志已受理但客户端丢回执：用同一请求的签名/证书材料调用 "
            "Rekor retrieve（或重放提交以收 409+Location）取回同一 UUID 回执，"
            "核对 inclusion proof/SET 后重建 bundle；"
            "禁止换新密钥重新签名导致重复日志条目。"
        )
    elif signature_confirmed:
        code = DECISION_RESUME_FROM_LOG
        action = (
            "签名阶段已有可验证材料、日志无受理记录：从日志提交继续"
            "（TSA 令牌可复用或重新获取，时间戳是叠加证据）。"
        )
    else:
        code = DECISION_RESTART_FROM_SIGN
        action = (
            "证据停在签名生成之前：签名/日志/时间服务均无本请求的确认记录，"
            "可安全地从签名阶段重试（Fulcio/CA 侧证书签发不绑定制品，属正常副作用）。"
        )

    return {
        "request_id": request_id,
        "decision_code": code,
        "decision": {
            DECISION_COMPLETE: "完整成功：bundle 已保存",
            DECISION_RECOVER_LOG: "日志受理后丢回执：取回既有回执并重建 bundle",
            DECISION_RESUME_FROM_LOG: "签名已确认：从日志提交继续",
            DECISION_RESTART_FROM_SIGN: "签名前停止：整条签发可安全重来",
            DECISION_NO_REQUEST: "缺少请求绑定：先重建制品-请求关联",
        }[code],
        "recommended_action": action,
        "evidence": evidence,
        "journal_kinds": kinds,
    }
