"""Structured public-key identity check records for the recheck workflow.

Every stage of the recovery story (construction/recovery, import, first
signing and the rotation/unavailability follow-ups) emits a
:class:`KeyCheckRecord`.  Records are plain JSON-serializable dictionaries so
the three fake-hardware-state runs leave auditable "records" on disk.

The identity used for comparison is the repository's own
``SSlibKey.keyid`` (SHA-256 over the canonical JSON of
``{keytype, scheme, keyval}``) plus the transport-level SHA-256 of the DER
SubjectPublicKeyInfo.  A token label / handle name is deliberately *not*
treated as key identity.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from securesystemslib.signer._key import SSlibKey

# Pipeline stages
STAGE_CONSTRUCTION = "construction"
STAGE_IMPORT = "import"
STAGE_FIRST_SIGNING = "first_signing"
STAGE_ROTATION_AUTHORIZATION = "rotation_authorization"
STAGE_REAPPROVAL = "reapproval"
STAGE_POST_ROTATION_SIGNING = "post_rotation_signing"
STAGE_TRANSIENT_RETRY = "transient_retry"
STAGE_TRANSIENT_ATTEMPT = "transient_retry_attempt"

# Check verdicts
STATUS_MATCH = "MATCH"
STATUS_MISMATCH = "MISMATCH"
STATUS_PENDING = "PENDING_VERIFICATION"
STATUS_ERROR = "ERROR"
STATUS_OK = "OK"

# Final scenario conclusions (machine codes + Chinese explanations)
CONCLUSION_ORIGINAL = "RECOVERED_ORIGINAL_KEY"
CONCLUSION_ROTATION = "EXPLICIT_ROTATION_CONFIRMED"
CONCLUSION_UNCONFIRMED = "IDENTITY_UNCONFIRMED_PENDING"
CONCLUSION_TRANSIENT_RECOVERED = "TRANSIENT_OUTAGE_RECOVERED"

CONCLUSION_ZH = {
    CONCLUSION_ORIGINAL: "恢复原键",
    CONCLUSION_ROTATION: "明确轮换",
    CONCLUSION_UNCONFIRMED: "无法确认当前身份",
    CONCLUSION_TRANSIENT_RECOVERED: "短时不可用后恢复并核对一致",
}


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def spki_sha256(sslib_key: SSlibKey) -> str:
    """SHA-256 fingerprint of the DER SubjectPublicKeyInfo of an SSlibKey."""
    pem = sslib_key.keyval["public"]
    public_key = serialization.load_pem_public_key(pem.encode("utf-8"))
    der = public_key.public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def key_identity(sslib_key: SSlibKey) -> dict[str, str]:
    """Return the cryptographic identity tuple used in check records."""
    fingerprint = spki_sha256(sslib_key)
    return {
        "keyid": sslib_key.keyid,
        "keyid_prefix": sslib_key.keyid[:16],
        "spki_sha256": fingerprint,
        "spki_prefix": fingerprint[:16],
        "scheme": sslib_key.scheme,
        "keytype": sslib_key.keytype,
    }


def key_identity_from_pem(pem: str, scheme: str) -> dict[str, str]:
    from securesystemslib.signer import SSlibKey as _SSlibKey

    public_key = serialization.load_pem_public_key(pem.encode("utf-8"))
    return key_identity(_SSlibKey.from_crypto(public_key, scheme=scheme))


@dataclass
class KeyCheckRecord:
    """One public-key reconciliation result at one pipeline stage."""

    scenario_id: str
    stage: str
    status: str
    checked_at: str = field(default_factory=utc_now_iso)
    handle: dict[str, Any] = field(default_factory=dict)
    approved: dict[str, Any] | None = None
    observed: dict[str, Any] | None = None
    comparison: dict[str, Any] = field(default_factory=dict)
    signature_check: dict[str, Any] | None = None
    message_zh: str = ""
    error: dict[str, str] | None = None
    attempts: list[dict[str, Any]] = field(default_factory=list)
    provenance: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def log_line(self) -> str:
        """One-line audit trail that prints identity, not just the name."""
        handle_name = self.handle.get("token_label") or self.handle.get(
            "uri"
        ) or "-"
        approved_id = (self.approved or {}).get("keyid_prefix", "-")
        observed_id = (self.observed or {}).get("keyid_prefix", "-")
        return (
            f"[KEY-CHECK] scenario={self.scenario_id} stage={self.stage:<24} "
            f"handle={handle_name!r} approved_keyid={approved_id} "
            f"observed_keyid={observed_id} status={self.status} "
            f"{self.message_zh}"
        )


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False)
        + "\n",
        encoding="utf-8",
    )


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
