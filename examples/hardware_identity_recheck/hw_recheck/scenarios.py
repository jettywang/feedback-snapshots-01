"""The three fake-hardware-state scenarios.

Each scenario boots the in-memory PKCS#11 service from one state record and
drives the *unmodified* repository signing flow:

* recovery: ``Signer.from_priv_key_uri(uri, approved_key, handler)``
  -> ``HSMSigner`` (the "existing hardware handle" recovery path),
* import:   ``HSMSigner.import_(keyid, label, secrets_handler)``,
* signing:  ``signer.sign(payload)`` -- the original signing interface.

The auditor records the public-key reconciliation result at the
construction, import and first-signing stages.  The three state records map
to the three required conclusions:

1. ``state-01-original-recovered`` -> RECOVERED_ORIGINAL_KEY
2. ``state-02-explicit-rotation``  -> EXPLICIT_ROTATION_CONFIRMED
3. ``state-03-identity-unconfirmed``-> IDENTITY_UNCONFIRMED_PENDING
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from securesystemslib.signer import Signature, Signer

from . import records as R
from .auditor import (
    SIGN_PROVENANCE,
    KeyIdentityAuditor,
    key_from_pem,
    read_current_device_key,
    retry_identity_read,
)
from .memory_pkcs11 import (
    MemoryHsmService,
    install_pkcs11_shim,
    pykcs11lib_env,
)

logger = logging.getLogger("hw_recheck")

EXAMPLE_DIR = Path(__file__).resolve().parent.parent
STATES_DIR = EXAMPLE_DIR / "states"
RECORDS_DIR = EXAMPLE_DIR / "records"

PAYLOADS: dict[str, bytes] = {
    "state-01-original-recovered": b"release-manifest/58350/state-01-recovered-original",
    "state-02-explicit-rotation": b"release-manifest/58350/state-02-explicit-rotation",
    "state-03-identity-unconfirmed": b"release-manifest/58350/state-03-identity-unconfirmed",
}
FLAKY_PAYLOAD = b"release-manifest/58350/flaky-transient-recovery"


@dataclass
class ScenarioResult:
    state_id: str
    title_zh: str
    conclusion_code: str
    conclusion_zh: str
    records: list[R.KeyCheckRecord]
    report: dict[str, Any]
    report_filename: str
    device_audit: list[dict[str, Any]] = field(default_factory=list)

    @property
    def as_expected(self) -> bool:
        return self.conclusion_code == self.report.get("expected_conclusion")


def load_all_states() -> list[dict[str, Any]]:
    return [
        R.read_json(path)
        for path in sorted(STATES_DIR.glob("state_*.json"))
    ]


def _handle(state: dict[str, Any]) -> dict[str, Any]:
    token = state["token"]
    handle = state["handle"]
    return {
        "scheme": "hsm",
        "uri": handle["uri"],
        "token_label": token["label"],
        "hsm_keyid": int(handle["keyid"]),
        "log_name_only": token.get("name_only_log", token["label"]),
    }


def _pin_handler(state: dict[str, Any]) -> Callable[[str], str]:
    pin = state["token"].get("pin", "")

    def secrets_handler(secret_name: str) -> str:
        logger.debug("secrets handler requested for %s", secret_name)
        return pin

    return secrets_handler


@contextmanager
def _runtime(state: dict[str, Any]):
    """Install the memory service for one state and set PYKCS11LIB."""
    service = MemoryHsmService.from_state_record(state)
    install_pkcs11_shim(service)
    with pykcs11lib_env():
        yield service


def _conclusion_report(
    state: dict[str, Any],
    handle: dict[str, Any],
    auditor: KeyIdentityAuditor,
    conclusion_code: str,
    conclusion_zh: str,
    device_audit: list[dict[str, Any]],
    extra: dict[str, Any] | None = None,
) -> ScenarioResult:
    report: dict[str, Any] = {
        "state_id": state["state_id"],
        "record_kind": state.get("record_kind", "fake_hardware_state"),
        "title_zh": state.get("title_zh", ""),
        "expected_conclusion": state.get("conclusion_code"),
        "conclusion_code": conclusion_code,
        "conclusion_zh": conclusion_zh,
        "handle": handle,
        "records": [record.to_dict() for record in auditor.records],
        "device_operation_audit": device_audit,
    }
    if extra:
        report.update(extra)
    return ScenarioResult(
        state_id=state["state_id"],
        title_zh=state.get("title_zh", ""),
        conclusion_code=conclusion_code,
        conclusion_zh=conclusion_zh,
        records=list(auditor.records),
        report=report,
        report_filename=state.get(
            "report_file", f"scenario_{state['state_id']}.json"
        ),
        device_audit=device_audit,
    )


def run_original(state: dict[str, Any]) -> ScenarioResult:
    """State 1: the recovered handle presents the exact approved key."""
    handle = _handle(state)
    auditor = KeyIdentityAuditor(state["state_id"], handle)
    approved = key_from_pem(state["approved_identity"]["public_key_pem"])
    payload = PAYLOADS[state["state_id"]]
    pin_handler = _pin_handler(state)
    pin = state["token"]["pin"]

    with _runtime(state) as service:
        token = service.get_token(handle["token_label"])
        logger.info(
            "(旧日志样式) 从已有硬件句柄恢复签名程序：日志只打印名字 "
            "label=%r（没有公钥指纹/keyid，名字不能证明密钥身份）",
            handle["log_name_only"],
        )

        # Stage 1 -- construction / recovery through the original factory.
        signer = Signer.from_priv_key_uri(
            handle["uri"], approved, pin_handler
        )
        try:
            current_key = read_current_device_key(
                handle["token_label"], handle["hsm_keyid"], pin
            )
            auditor.fingerprint_check(
                R.STAGE_CONSTRUCTION,
                approved,
                current_key,
                match_message=(
                    "构造/恢复阶段：句柄当前公钥与发布者已批准公钥的 "
                    "keyid/SPKI 指纹完全一致。"
                ),
                mismatch_message=(
                    "构造/恢复阶段：句柄当前公钥与已批准公钥指纹不一致！"
                ),
            )
        except Exception as exc:
            current_key = None
            auditor.failure_record(
                R.STAGE_CONSTRUCTION, approved, exc,
                stage_message="construction live public-key read",
            )

        # Stage 2 -- import through the real HSMSigner.import_ classmethod.
        imported_key = None
        try:
            imported_uri, imported_key = __import__(
                "securesystemslib.signer._hsm_signer", fromlist=["HSMSigner"]
            ).HSMSigner.import_(
                handle["hsm_keyid"], handle["token_label"], pin_handler
            )
            auditor.make_record(
                R.STAGE_IMPORT,
                R.STATUS_OK,
                comparison={"imported_uri": imported_uri},
                message_zh=f"HSMSigner.import_ 返回 URI：{imported_uri}",
            )
            auditor.fingerprint_check(
                R.STAGE_IMPORT,
                approved,
                imported_key,
                match_message=(
                    "导入阶段：import_ 从设备导出的公钥与已批准公钥一致，"
                    "导入身份核对通过。"
                ),
                mismatch_message=(
                    "导入阶段：import_ 导出的公钥与已批准公钥不一致！"
                ),
            )
        except Exception as exc:
            auditor.failure_record(
                R.STAGE_IMPORT, approved, exc,
                stage_message="HSMSigner.import_",
            )

        # Stage 3 -- first signing via the unchanged original interface.
        signature = None
        try:
            signature = signer.sign(payload)
        except Exception as exc:
            auditor.failure_record(
                R.STAGE_FIRST_SIGNING, approved, exc,
                stage_message="signer.sign",
                extra_comparison={
                    "sign_invoked": True,
                    "sign_interface": SIGN_PROVENANCE["sign_interface"],
                },
                provenance=SIGN_PROVENANCE,
            )

        device_current = current_key
        try:
            device_current = read_current_device_key(
                handle["token_label"], handle["hsm_keyid"], pin
            )
        except Exception as exc:
            logger.warning("sign-stage device key re-read failed: %s", exc)

        if signature is not None:
            auditor.signature_consumption_check(
                R.STAGE_FIRST_SIGNING,
                signature,
                approved,
                device_current or imported_key or current_key,
                payload,
                match_message=(
                    "首次签名：原 signer.sign() 产出的签名经已批准公钥 "
                    "verify_signature 通过，证明本次真正消费的就是已批准公钥。"
                ),
                mismatch_message=(
                    "首次签名：签名无法被已批准公钥验证，实际消费的是其他键！"
                ),
            )
            signing_info = {
                "signer_class": type(signer).__name__,
                "signature_keyid_label": signature.keyid,
                "signature_der_hex_prefix": signature.signature[:32],
                "payload_sha256": __import__("hashlib")
                .sha256(payload)
                .hexdigest(),
            }
        else:
            signing_info = {"signer_class": type(signer).__name__, "produced": False}

        device_audit = list(token.audit)

    stage_status = {record.stage: record.status for record in auditor.records}
    confirmed = (
        stage_status.get(R.STAGE_CONSTRUCTION) == R.STATUS_MATCH
        and stage_status.get(R.STAGE_IMPORT) == R.STATUS_MATCH
        and stage_status.get(R.STAGE_FIRST_SIGNING) == R.STATUS_MATCH
    )
    conclusion_code = (
        R.CONCLUSION_ORIGINAL if confirmed else R.STATUS_ERROR
    )
    conclusion_zh = (
        "结论【恢复原键】：同名硬件句柄恢复后，构造、导入、首次签名三个阶段的"
        "公钥指纹均等于发布者已批准公钥 "
        f"keyid={R.key_identity(approved)['keyid_prefix']}…，且首次签名经"
        "该批准公钥验签通过。发布者可以确定：恢复后真正被签名消费的就是"
        "已经批准的公钥；日志中的设备名字只用于定位句柄，身份判据是公钥指纹。"
        if confirmed
        else "结论【核对异常】：原键场景的三阶段核对未全部通过，请检查记录。"
    )

    return _conclusion_report(
        state, handle, auditor, conclusion_code, conclusion_zh,
        device_audit,
        extra={
            "approved_identity": R.key_identity(approved),
            "signing": signing_info,
            "stage_status": stage_status,
        },
    )


def run_rotation(state: dict[str, Any]) -> ScenarioResult:
    """State 2: same handle name/id, but the device key was explicitly rotated."""
    handle = _handle(state)
    auditor = KeyIdentityAuditor(state["state_id"], handle)
    old_approval = key_from_pem(
        state["previous_approved_identity"]["public_key_pem"]
    )
    new_approval = key_from_pem(
        state["new_approved_identity"]["public_key_pem"]
    )
    rotation = state["rotation"]
    payload = PAYLOADS[state["state_id"]]
    pin_handler = _pin_handler(state)
    pin = state["token"]["pin"]

    with _runtime(state) as service:
        token = service.get_token(handle["token_label"])
        logger.info(
            "(旧日志样式) 恢复签名程序：label=%r 与轮换前完全同名、keyid 槽位"
            "仍为 %s——仅看名字会误判为同一把键",
            handle["log_name_only"], handle["hsm_keyid"],
        )

        # Rotation authorization: the rotation statement must be signed by the
        # previous approved key (an explicit, authorized rotation).
        statement = rotation["statement_message"].encode("utf-8")
        rotation_signature = Signature(
            rotation["signer_keyid"],
            rotation["authorization_signature_der_hex"],
        )
        rotation_valid = False
        rotation_error = None
        try:
            old_approval.verify_signature(rotation_signature, statement)
            rotation_valid = True
        except Exception as exc:
            rotation_error = f"{type(exc).__name__}: {exc}"
        auditor.make_record(
            R.STAGE_ROTATION_AUTHORIZATION,
            R.STATUS_MATCH if rotation_valid else R.STATUS_MISMATCH,
            approved=old_approval,
            observed=new_approval,
            signature_check={
                "rotation_statement_verified_by_previous_approved_key": rotation_valid,
                "rotation_id": rotation["rotation_id"],
                "authorizer": rotation.get("authorizer"),
                "error": rotation_error,
            },
            message_zh=(
                "轮换授权声明由旧批准公钥验签通过：这是一次明确、可追溯的"
                "密钥轮换，而非同名句柄被未知材料替换。"
                if rotation_valid
                else f"轮换授权声明验签失败：{rotation_error}"
            ),
        )

        # Stage 1 -- recovery using the publisher's STORED (pre-rotation)
        # approval record, exactly what the old recovery flow would do.
        old_signer = Signer.from_priv_key_uri(
            handle["uri"], old_approval, pin_handler
        )
        try:
            current_key = read_current_device_key(
                handle["token_label"], handle["hsm_keyid"], pin
            )
            auditor.fingerprint_check(
                R.STAGE_CONSTRUCTION,
                old_approval,
                current_key,
                match_message="构造恢复：当前键与旧批准键一致（未发生轮换）。",
                mismatch_message=(
                    "构造/恢复阶段：句柄名字与 keyid 未变，但设备当前公钥"
                    "指纹已不同于旧批准键——同名句柄发生了密钥身份切换。"
                ),
                compared_against="previous_approved",
            )
        except Exception as exc:
            current_key = None
            auditor.failure_record(
                R.STAGE_CONSTRUCTION, old_approval, exc,
                stage_message="construction live public-key read",
            )

        # Stage 2 -- import exports the rotated key.
        imported_key = None
        try:
            _uri, imported_key = (
                __import__(
                    "securesystemslib.signer._hsm_signer", fromlist=["HSMSigner"]
                )
                .HSMSigner.import_(
                    handle["hsm_keyid"], handle["token_label"], pin_handler
                )
            )
            auditor.fingerprint_check(
                R.STAGE_IMPORT,
                old_approval,
                imported_key,
                match_message="导入公钥与旧批准键一致。",
                mismatch_message=(
                    "导入阶段：import_ 导出的是轮换后的新公钥，与旧批准键"
                    "指纹不同（MISMATCH，符合轮换记录）。"
                ),
                compared_against="previous_approved",
            )
        except Exception as exc:
            auditor.failure_record(
                R.STAGE_IMPORT, old_approval, exc,
                stage_message="HSMSigner.import_",
            )

        # Explicit re-approval: accept the rotated identity only because the
        # rotation authorization validates AND the device key matches the
        # rotation target that the publisher approves.
        rotation_target_match = (
            imported_key is not None
            and imported_key.keyid == new_approval.keyid
        )
        reapproval_ok = rotation_valid and rotation_target_match
        auditor.make_record(
            R.STAGE_REAPPROVAL,
            R.STATUS_MATCH if reapproval_ok else R.STATUS_MISMATCH,
            approved=new_approval,
            observed=imported_key,
            comparison={
                "explicit_rotation_authorized": rotation_valid,
                "imported_matches_rotation_target": rotation_target_match,
                "new_approval_id": state["new_approved_identity"]["approval_id"],
            },
            message_zh=(
                "发布者按轮换流程完成新公钥批准（re-approval），批准钉扎从"
                f"旧 keyid={R.key_identity(old_approval)['keyid_prefix']}… "
                f"切换到新 keyid={R.key_identity(new_approval)['keyid_prefix']}…。"
                if reapproval_ok
                else "轮换授权或新键指纹不满足，不能完成重新批准。"
            ),
        )

        # Stage 3a -- first ordinary signing with the signer recovered from
        # the OLD stored approval. The original sign() interface is used;
        # the device signs with whatever key it currently holds (K2).
        old_signature = None
        try:
            old_signature = old_signer.sign(payload)
        except Exception as exc:
            auditor.failure_record(
                R.STAGE_FIRST_SIGNING, old_approval, exc,
                stage_message="old-approval signer.sign",
                extra_comparison={"sign_invoked": True},
                provenance=SIGN_PROVENANCE,
            )

        device_current = current_key
        try:
            device_current = read_current_device_key(
                handle["token_label"], handle["hsm_keyid"], pin
            )
        except Exception as exc:
            logger.warning("sign-stage device key re-read failed: %s", exc)

        if old_signature is not None:
            auditor.signature_consumption_check(
                R.STAGE_FIRST_SIGNING,
                old_signature,
                old_approval,
                device_current,
                payload,
                match_message="首次签名恰好由旧批准键产生。",
                mismatch_message=(
                    "首次签名用旧批准公钥验证失败、却能用设备当前轮换键"
                    "验证通过：原签名接口实际消费的是轮换后的新公钥；"
                    "Signature 上的 keyid 标签仍写着旧批准 keyid，标签不可信。"
                ),
            )

        # Stage 3b -- after explicit re-approval, recover again with the new
        # approved key and call the SAME original signing interface.
        new_signer = Signer.from_priv_key_uri(
            handle["uri"], new_approval, pin_handler
        )
        new_signature = new_signer.sign(payload)
        auditor.signature_consumption_check(
            R.STAGE_POST_ROTATION_SIGNING,
            new_signature,
            new_approval,
            device_current,
            payload,
            match_message=(
                "重新批准后恢复的签名器仍走原 signer.sign() 接口，签名经"
                "新批准公钥 verify_signature 通过——轮换后的键成为发布者"
                "当前认可的消费身份。"
            ),
            mismatch_message="重新批准后的签名未通过新批准公钥验证！",
        )

        device_audit = list(token.audit)
        signing_info = {
            "old_recovery_signature_keyid_label": (
                old_signature.keyid if old_signature else None
            ),
            "post_rotation_signature_keyid": new_signature.keyid,
            "payload_sha256": __import__("hashlib")
            .sha256(payload)
            .hexdigest(),
        }

    first = next(
        (record for record in auditor.records if record.stage == R.STAGE_FIRST_SIGNING),
        None,
    )
    first_check = (first.signature_check or {}) if first else {}
    rotation_story_confirmed = (
        reapproval_ok
        and first_check.get("approved_verified") is False
        and first_check.get("device_current_verified") is True
    )
    post = next(
        (
            record
            for record in auditor.records
            if record.stage == R.STAGE_POST_ROTATION_SIGNING
        ),
        None,
    )
    post_ok = (
        post is not None
        and (post.signature_check or {}).get("approved_verified") is True
    )

    if rotation_story_confirmed and post_ok:
        conclusion_code = R.CONCLUSION_ROTATION
        conclusion_zh = (
            "结论【明确轮换】：句柄名字与 keyid 槽位保持不变，但设备当前身份"
            f"已从旧批准键 {R.key_identity(old_approval)['keyid_prefix']}… "
            f"轮换为新键 {R.key_identity(new_approval)['keyid_prefix']}…。"
            "构造与导入阶段的指纹核对捕获了这次漂移；轮换声明经旧批准键验签"
            "有效，发布者显式重新批准新键；旧批准公钥验证首次签名失败、设备"
            "当前键验证通过，重新批准后原签名接口的签名由新批准公钥验证通过。"
            "因此发布者以‘实际验证通过的键’为准：同名句柄不等于同一身份，"
            "轮换必须有授权记录并重新钉扎批准公钥。"
        )
    else:
        conclusion_code = R.STATUS_ERROR
        conclusion_zh = "结论【轮换核对异常】：轮换证据链未完整闭合，详见记录。"

    return _conclusion_report(
        state, handle, auditor, conclusion_code, conclusion_zh,
        device_audit,
        extra={
            "previous_approval": R.key_identity(old_approval),
            "rotated_approval": R.key_identity(new_approval),
            "rotation_event": {
                key: rotation.get(key)
                for key in (
                    "rotation_id", "reason", "rotated_at", "authorizer",
                    "statement_message",
                )
            },
            "signing": signing_info,
            "stage_status": {
                record.stage: record.status for record in auditor.records
            },
            "rotation_story_confirmed": rotation_story_confirmed,
            "post_rotation_verified": post_ok,
        },
    )


def run_unconfirmed(state: dict[str, Any]) -> ScenarioResult:
    """State 3: the handle name resolves but current identity cannot be read."""
    handle = _handle(state)
    auditor = KeyIdentityAuditor(state["state_id"], handle)
    approved = key_from_pem(state["approved_identity"]["public_key_pem"])
    payload = PAYLOADS[state["state_id"]]
    pin_handler = _pin_handler(state)
    pin = state["token"]["pin"]
    fault_detail = state.get("faults", {}).get(
        "detail_zh", "硬件服务不可用"
    )

    with _runtime(state) as service:
        token = service.get_token(handle["token_label"])
        logger.info(
            "(旧日志样式) 恢复签名程序：日志仍能打印句柄名字 label=%r，"
            "但名字可解析不代表当前公钥可取",
            handle["log_name_only"],
        )

        # Recovery construction itself does not touch the device for HSM;
        # the identity reconciliation immediately tries to read current key.
        signer = Signer.from_priv_key_uri(
            handle["uri"], approved, pin_handler
        )

        try:
            current_key = read_current_device_key(
                handle["token_label"], handle["hsm_keyid"], pin
            )
            auditor.fingerprint_check(
                R.STAGE_CONSTRUCTION, approved, current_key,
                match_message="服务恢复，构造阶段核对一致。",
                mismatch_message="构造阶段核对发现身份不一致。",
            )
        except Exception as exc:
            current_key = None
            auditor.failure_record(
                R.STAGE_CONSTRUCTION, approved, exc,
                stage_message="construction live public-key read",
            )

        try:
            _uri, imported_key = (
                __import__(
                    "securesystemslib.signer._hsm_signer", fromlist=["HSMSigner"]
                )
                .HSMSigner.import_(
                    handle["hsm_keyid"], handle["token_label"], pin_handler
                )
            )
            auditor.fingerprint_check(
                R.STAGE_IMPORT, approved, imported_key,
                match_message="导入阶段核对一致。",
                mismatch_message="导入阶段核对发现身份不一致。",
            )
        except Exception as exc:
            auditor.failure_record(
                R.STAGE_IMPORT, approved, exc,
                stage_message="HSMSigner.import_",
            )

        signature = None
        try:
            # Ordinary call still goes through the original signing interface.
            signature = signer.sign(payload)
        except Exception as exc:
            auditor.failure_record(
                R.STAGE_FIRST_SIGNING, approved, exc,
                stage_message="signer.sign",
                extra_comparison={
                    "sign_invoked": True,
                    "sign_interface": SIGN_PROVENANCE["sign_interface"],
                },
                provenance=SIGN_PROVENANCE,
            )

        if signature is not None:
            auditor.signature_consumption_check(
                R.STAGE_FIRST_SIGNING,
                signature,
                approved,
                current_key,
                payload,
                match_message="服务可用且签名经批准公钥验证通过。",
                mismatch_message="签名未通过批准公钥验证。",
            )

        device_audit = list(token.audit)

    stage_status = {record.stage: record.status for record in auditor.records}
    all_pending = all(
        stage_status.get(stage) == R.STATUS_PENDING
        for stage in (
            R.STAGE_CONSTRUCTION,
            R.STAGE_IMPORT,
            R.STAGE_FIRST_SIGNING,
        )
    )
    conclusion_code = (
        R.CONCLUSION_UNCONFIRMED if all_pending else R.STATUS_ERROR
    )
    conclusion_zh = (
        "结论【无法确认当前身份】：句柄名字/URI 仍可定位到同一个内存硬件"
        f"句柄（label={handle['token_label']!r}），但服务在核对窗口内无法返回"
        f"当前公钥或密钥对象（{fault_detail}）。构造、导入、首次签名三个阶段"
        "的公钥核对结果全部标记为 PENDING_VERIFICATION（结果待核对）；普通"
        " signer.sign() 调用仍按原接口发起，但同样因短时/持续不可用失败。"
        "发布者此时不能声称‘消费的是已批准公钥’，应中止发布、保留待核对记录，"
        "待硬件服务恢复后重跑本例子补齐三阶段核对（见抖动重试演示）。"
        if all_pending
        else "结论【身份核对异常】：不可用状态下出现了非预期的确定判据，详见记录。"
    )

    return _conclusion_report(
        state, handle, auditor, conclusion_code, conclusion_zh,
        device_audit,
        extra={
            "approved_identity": R.key_identity(approved),
            "stage_status": stage_status,
            "unavailability_detail_zh": fault_detail,
        },
    )


def run_flaky_retry(state: dict[str, Any]) -> ScenarioResult:
    """Capability demo: a SHORT outage marks checks pending then recovers."""
    handle = _handle(state)
    flaky = state.get("flaky_demo", {})
    fail_first = int(flaky.get("fail_first_identity_reads", 2))

    service = MemoryHsmService.from_state_record(state)
    token = service.get_token(handle["token_label"])
    # The demo isolates the identity-read channel: the first N reads fail,
    # afterwards both identity reads and signing work normally.
    token.identity_read_failures = fail_first
    token.private_lookup_failures = 0
    install_pkcs11_shim(service)

    auditor = KeyIdentityAuditor(
        f"{state['state_id']}#flaky-transient", handle
    )
    approved = key_from_pem(state["approved_identity"]["public_key_pem"])
    pin = state["token"]["pin"]

    with pykcs11lib_env():
        observed = retry_identity_read(
            auditor,
            scenario_id=auditor.scenario_id,
            stage=R.STAGE_TRANSIENT_RETRY,
            read_call=lambda: read_current_device_key(
                handle["token_label"], handle["hsm_keyid"], pin
            ),
            approved=approved,
            max_attempts=fail_first + 2,
        )

        signer = Signer.from_priv_key_uri(
            handle["uri"], approved, _pin_handler(state)
        )
        signature = signer.sign(FLAKY_PAYLOAD)
        auditor.signature_consumption_check(
            R.STAGE_FIRST_SIGNING,
            signature,
            approved,
            observed,
            FLAKY_PAYLOAD,
            match_message=(
                "短时不可用恢复后，原 signer.sign() 接口调用成功，签名经"
                "已批准公钥验证通过；此前失败的核对已逐条标记为待核对。"
            ),
            mismatch_message="恢复后签名验证仍未通过。",
        )
        device_audit = list(token.audit)

    final_match = observed is not None and observed.keyid == approved.keyid
    signing_ok = any(
        record.stage == R.STAGE_FIRST_SIGNING
        and (record.signature_check or {}).get("approved_verified") is True
        for record in auditor.records
    )
    conclusion_code = (
        R.CONCLUSION_TRANSIENT_RECOVERED
        if final_match and signing_ok
        else R.STATUS_ERROR
    )
    conclusion_zh = (
        f"短时不可用演示：前 {fail_first} 次当前公钥读取失败，各次均留下 "
        "PENDING_VERIFICATION（结果待核对）记录；故障计数耗尽后重试取得与"
        "批准键一致的公钥，随后原签名接口成功并通过批准公钥验签。"
    )

    report = {
        "state_id": f"{state['state_id']}#flaky-transient",
        "title_zh": "附：短时不可用 -> 结果待核对 -> 重试恢复",
        "expected_conclusion": R.CONCLUSION_TRANSIENT_RECOVERED,
        "conclusion_code": conclusion_code,
        "conclusion_zh": conclusion_zh,
        "handle": handle,
        "records": [record.to_dict() for record in auditor.records],
        "device_operation_audit": device_audit,
        "approved_identity": R.key_identity(approved),
    }
    return ScenarioResult(
        state_id=report["state_id"],
        title_zh=report["title_zh"],
        conclusion_code=conclusion_code,
        conclusion_zh=conclusion_zh,
        records=list(auditor.records),
        report=report,
        report_filename="scenario_04_flaky_transient_retry.json",
        device_audit=device_audit,
    )


def write_evidence(outdir: Path | str = RECORDS_DIR) -> dict[str, Any]:
    """Run all three state scenarios plus the flaky demo and persist records."""
    out_path = Path(outdir)
    out_path.mkdir(parents=True, exist_ok=True)

    states = load_all_states()
    runners = [run_original, run_rotation, run_unconfirmed]
    results = [runner(state) for runner, state in zip(runners, states)]
    flaky_result = run_flaky_retry(states[2])
    all_results = [*results, flaky_result]

    all_records: list[dict[str, Any]] = []
    scenario_summaries: list[dict[str, Any]] = []
    for result in all_results:
        R.write_json(out_path / result.report_filename, result.report)
        all_records.extend(record.to_dict() for record in result.records)
        scenario_summaries.append(
            {
                "state_id": result.state_id,
                "title_zh": result.title_zh,
                "conclusion_code": result.conclusion_code,
                "conclusion_zh": result.conclusion_zh,
                "expected_conclusion": result.report.get(
                    "expected_conclusion"
                ),
                "as_expected": result.as_expected,
                "record_file": result.report_filename,
                "stage_status": result.report.get("stage_status", {}),
            }
        )

    R.write_jsonl(out_path / "check_records.jsonl", all_records)

    summary = {
        "task": (
            "签名程序从已有硬件句柄恢复后，验证发布者如何确定真正消费的是"
            "已经批准的公钥"
        ),
        "question_id": "FB-20261203-WORK-58350",
        "generated_at": R.utc_now_iso(),
        "outdir": str(out_path),
        "method": (
            "内存 PKCS#11 服务模型（hw_recheck.memory_pkcs11）注入假 pkcs11 "
            "模块，驱动未修改的 securesystemslib HSMSigner；构造/导入/首次签名"
            "三阶段留下 KeyCheckRecord；普通签名仍走 Signer.sign 原接口；"
            "不可用标记 PENDING_VERIFICATION。"
        ),
        "identity_criteria": [
            "SSlibKey.keyid = sha256(canonical_json({keytype,scheme,keyval}))",
            "spki_sha256 = sha256(DER SubjectPublicKeyInfo)",
            "最终消费证据：Signature 经已批准 SSlibKey.verify_signature 通过",
            "token label / handle 名字仅用于定位句柄，不作为密钥身份",
        ],
        "scenarios": scenario_summaries,
        "all_expected_conclusions": all(
            item["as_expected"] for item in scenario_summaries
        ),
        "evidence_files": [
            item["record_file"] for item in scenario_summaries
        ]
        + ["check_records.jsonl", "run_summary.json"],
    }
    R.write_json(out_path / "run_summary.json", summary)
    return summary
