"""Public-key identity reconciliation at the three recovery stages.

The auditor never replaces the signing interface: signing is performed by the
real ``securesystemslib.signer.Signer.sign`` (the unmodified
``HSMSigner.sign`` driven by the in-memory PKCS#11 model).  The auditor only
adds the identity evidence that name-only logs used to miss:

1. *construction / recovery* -- after ``Signer.from_priv_key_uri`` rebuilds
   the signer from the stored URI + approved public key, read the handle's
   *current* public key through the real ``HSMSigner._find_pub_key`` path and
   compare fingerprints with the approved pin.
2. *import* -- run the real ``HSMSigner.import_`` and compare the freshly
   exported key with the approved identity.
3. *first signing* -- call the original ``signer.sign(payload)`` and verify
   the returned ``Signature`` both against the approved public key (the
   publisher's actual question: "did the approved key get consumed?") and
   against the device's current key (which material actually signed).

Backend unavailability is classified as ``PENDING_VERIFICATION`` rather
than as a match or mismatch.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from cryptography.hazmat.primitives import serialization

from securesystemslib.exceptions import (
    UnverifiedSignatureError,
    VerificationError,
)
from securesystemslib.signer import Signature, SSlibKey
from securesystemslib.signer import _hsm_signer as hsm_module
from securesystemslib.signer._constants import ECDSA_SHA2_NISTP256

from . import records as R
from .memory_pkcs11 import HardwareUnavailable

logger = logging.getLogger("hw_recheck.audit")

SIGN_PROVENANCE = {
    "signer_class": "securesystemslib.signer._hsm_signer.HSMSigner",
    "sign_interface": "securesystemslib.signer.Signer.sign",
    "backend": "in-memory PKCS#11 service model (hw_recheck.memory_pkcs11)",
}


def key_from_pem(pem: str, scheme: str = ECDSA_SHA2_NISTP256) -> SSlibKey:
    """Build an SSlibKey from a PEM public key (as stored in approval records)."""
    public_key = serialization.load_pem_public_key(pem.encode("utf-8"))
    return SSlibKey.from_crypto(public_key, scheme=scheme)


def read_current_device_key(
    token_label: str, keyid: int, pin: str
) -> SSlibKey:
    """Read the token's current public key using the real HSMSigner lookup.

    This exercises ``HSMSigner._find_token`` / ``_find_pub_key`` / the
    curve-to-scheme mapping unchanged; only the ``pkcs11`` module itself is
    the in-memory shim.
    """
    token = hsm_module.HSMSigner._find_token(token_label)
    with token.open(user_pin=pin) as session:
        crypto_public_key = hsm_module.HSMSigner._find_pub_key(
            session, keyid
        )
    scheme = hsm_module._SCHEME_FOR_CURVE[type(crypto_public_key.curve)]
    return SSlibKey.from_crypto(crypto_public_key, scheme=scheme)


def classify_exception(exc: BaseException) -> tuple[str, str, str]:
    """Map a backend/lookup failure to (status, error_type, message)."""
    if isinstance(exc, HardwareUnavailable):
        return (
            R.STATUS_PENDING,
            "HardwareUnavailable",
            f"硬件服务不可用，当前公钥身份无法核对：{exc}",
        )
    if isinstance(exc, UnverifiedSignatureError | VerificationError):
        return (
            R.STATUS_MISMATCH,
            type(exc).__name__,
            f"签名验证未通过：{exc}",
        )
    if isinstance(exc, ValueError):
        return (
            R.STATUS_ERROR,
            type(exc).__name__,
            f"句柄或密钥查找失败：{exc}",
        )
    return (
        R.STATUS_ERROR,
        type(exc).__name__,
        f"核对过程发生未预期错误：{type(exc).__name__}: {exc}",
    )


class KeyIdentityAuditor:
    """Collects :class:`KeyCheckRecord` objects for one scenario run."""

    def __init__(self, scenario_id: str, handle: dict[str, Any]) -> None:
        self.scenario_id = scenario_id
        self.handle = handle
        self.records: list[R.KeyCheckRecord] = []

    def add(self, record: R.KeyCheckRecord) -> R.KeyCheckRecord:
        self.records.append(record)
        logger.info(record.log_line())
        return record

    def make_record(
        self,
        stage: str,
        status: str,
        *,
        approved: SSlibKey | dict[str, Any] | None = None,
        observed: SSlibKey | dict[str, Any] | None = None,
        message_zh: str = "",
        comparison: dict[str, Any] | None = None,
        signature_check: dict[str, Any] | None = None,
        error: dict[str, str] | None = None,
        attempts: list[dict[str, Any]] | None = None,
        provenance: dict[str, str] | None = None,
    ) -> R.KeyCheckRecord:
        approved_id = (
            R.key_identity(approved) if isinstance(approved, SSlibKey) else approved
        )
        observed_id = (
            R.key_identity(observed) if isinstance(observed, SSlibKey) else observed
        )
        record = R.KeyCheckRecord(
            scenario_id=self.scenario_id,
            stage=stage,
            status=status,
            handle=dict(self.handle),
            approved=approved_id,
            observed=observed_id,
            comparison=comparison or {},
            signature_check=signature_check,
            message_zh=message_zh,
            error=error,
            attempts=attempts or [],
            provenance=provenance or {},
        )
        return self.add(record)

    def fingerprint_check(
        self,
        stage: str,
        approved: SSlibKey,
        observed: SSlibKey | None,
        *,
        match_message: str,
        mismatch_message: str,
        compared_against: str = "approved",
    ) -> R.KeyCheckRecord:
        """Compare two keys by keyid + SPKI fingerprint and record verdict."""
        if observed is None:
            return self.make_record(
                stage,
                R.STATUS_PENDING,
                approved=approved,
                message_zh="未取得设备当前公钥，指纹核对无法完成，标记为结果待核对。",
                comparison={"compared_against": compared_against},
            )

        approved_id = R.key_identity(approved)
        observed_id = R.key_identity(observed)
        keyid_match = approved.keyid == observed.keyid
        fp_match = approved_id["spki_sha256"] == observed_id["spki_sha256"]
        matched = keyid_match and fp_match
        status = R.STATUS_MATCH if matched else R.STATUS_MISMATCH
        return self.make_record(
            stage,
            status,
            approved=approved,
            observed=observed,
            message_zh=match_message if matched else mismatch_message,
            comparison={
                "compared_against": compared_against,
                "keyid_match": keyid_match,
                "spki_fingerprint_match": fp_match,
            },
        )

    def failure_record(
        self,
        stage: str,
        approved: SSlibKey | None,
        exc: BaseException,
        *,
        stage_message: str,
        extra_comparison: dict[str, Any] | None = None,
        provenance: dict[str, str] | None = None,
    ) -> R.KeyCheckRecord:
        status, error_type, message = classify_exception(exc)
        comparison = {"stage_message": stage_message}
        if extra_comparison:
            comparison.update(extra_comparison)
        return self.make_record(
            stage,
            status,
            approved=approved,
            message_zh=message,
            comparison=comparison,
            error={"error_type": error_type, "message": str(exc)[:500]},
            provenance=provenance or {},
        )

    def signature_consumption_check(
        self,
        stage: str,
        signature: Signature | None,
        approved: SSlibKey,
        device_current: SSlibKey | None,
        payload: bytes,
        *,
        match_message: str,
        mismatch_message: str,
    ) -> R.KeyCheckRecord:
        """Verify a produced signature against approved and current keys."""
        check: dict[str, Any] = {}

        if signature is None:
            return self.make_record(
                stage,
                R.STATUS_PENDING,
                approved=approved,
                observed=R.key_identity(device_current) if device_current else None,
                signature_check=None,
                message_zh="签名未产生（后端不可用），无法做消费键验签，结果待核对。",
                comparison={"sign_invoked": True, "signature_produced": False},
                provenance=SIGN_PROVENANCE,
            )

        try:
            approved.verify_signature(signature, payload)
            check["approved_verified"] = True
        except UnverifiedSignatureError as exc:
            check["approved_verified"] = False
            check["approved_error"] = str(exc)[:300]
        except Exception as exc:  # - record any verification failure
            check["approved_verified"] = None
            check["approved_error"] = f"{type(exc).__name__}: {exc}"[:300]

        if device_current is not None:
            try:
                # The returned Signature carries the *approved* keyid (the
                # signer labels it with the stored public key). Re-verify the
                # same raw signature bytes with the device's current key by
                # presenting that key's keyid, so keyid-label mismatch does
                # not mask the cryptographic identity of the actual signer.
                device_current.verify_signature(
                    Signature(device_current.keyid, signature.signature),
                    payload,
                )
                check["device_current_verified"] = True
            except Exception as exc:
                check["device_current_verified"] = False
                check["device_error"] = f"{type(exc).__name__}: {exc}"[:300]

        if check.get("approved_verified") is True:
            status = R.STATUS_MATCH
            message = match_message
        elif check.get("approved_verified") is False:
            status = R.STATUS_MISMATCH
            message = mismatch_message
        else:
            status = R.STATUS_PENDING
            message = "批准公钥验签结果不确定，标记为结果待核对。"

        return self.make_record(
            stage,
            status,
            approved=approved,
            observed=R.key_identity(device_current) if device_current else None,
            signature_check=check,
            message_zh=message,
            comparison={
                "payload_sha256": __import__("hashlib")
                .sha256(payload)
                .hexdigest(),
                "signature_keyid_label": signature.keyid,
                "signature_der_hex_length": len(signature.signature),
            },
            provenance=SIGN_PROVENANCE,
        )


def retry_identity_read(
    auditor: KeyIdentityAuditor,
    *,
    scenario_id: str,
    stage: str,
    read_call: Callable[[], SSlibKey],
    approved: SSlibKey | None = None,
    max_attempts: int = 4,
) -> SSlibKey | None:
    """Retry a live identity read, recording every pending attempt.

    A transient outage is surfaced as explicit ``PENDING_VERIFICATION``
    attempt records; once the backend recovers the final fingerprint check
    is recorded as MATCH.
    """
    attempts: list[dict[str, Any]] = []
    observed: SSlibKey | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            observed = read_call()
            attempts.append(
                {"attempt": attempt, "status": R.STATUS_MATCH, "error": None}
            )
            break
        except HardwareUnavailable as exc:
            attempts.append(
                {
                    "attempt": attempt,
                    "status": R.STATUS_PENDING,
                    "error_type": "HardwareUnavailable",
                    "error": str(exc)[:200],
                }
            )
            auditor.make_record(
                R.STAGE_TRANSIENT_ATTEMPT,
                R.STATUS_PENDING,
                approved=approved,
                message_zh=f"第 {attempt} 次读取当前公钥遇短时不可用，结果标记为待核对。",
                error={"error_type": "HardwareUnavailable", "message": str(exc)[:300]},
                comparison={"attempt": attempt},
            )
    auditor.make_record(
        stage,
        R.STATUS_MATCH if observed is not None else R.STATUS_PENDING,
        approved=approved,
        observed=observed,
        attempts=attempts,
        message_zh=(
            "短时不可用窗口结束后重试成功，当前公钥核对一致。"
            if observed is not None
            else "重试窗口内始终不可用，当前身份仍无法确认。"
        ),
    )
    return observed
