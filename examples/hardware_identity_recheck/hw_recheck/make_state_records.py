"""Generate the three deterministic fake-hardware state records.

Run from the example directory::

    ../../.venv/bin/python -m hw_recheck.make_state_records

or directly::

    .venv/bin/python examples/hardware_identity_recheck/hw_recheck/make_state_records.py

The records under ``states/`` are the "three fake hardware state records"
delivered with the example.  They contain real EC public keys (PEM +
SSlibKey keyid + SPKI fingerprint) derived from labelled fake-device seeds and,
for the rotation state, a real ECDSA authorization signature made by the
previous approved key.  The corresponding private material exists only as a
deterministic seed inside the in-memory model -- these are fake devices, not
real keys.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlencode

# Allow direct execution (python hw_recheck/make_state_records.py).
_EXAMPLE_DIR = Path(__file__).resolve().parent.parent
if str(_EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(_EXAMPLE_DIR))
_REPO_ROOT = _EXAMPLE_DIR.parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from hw_recheck.memory_pkcs11 import (  # noqa: E402
    derive_ec_private,
    public_pem,
    spki_sha256_hex,
)
from securesystemslib.signer import SSlibKey  # noqa: E402
from securesystemslib.signer._constants import ECDSA_SHA2_NISTP256  # noqa: E402

STATES_DIR = _EXAMPLE_DIR / "states"

LABEL = "Publisher HSM #15835999"
KEYID = 2
PIN = "123456"
CREATED_AT = "2026-12-03T00:00:00Z"

URI = f"hsm:{KEYID}?{urlencode({'label': LABEL})}"


def key_record(seed: str, curve: str = "SECP256R1") -> dict:
    """Return public identity material for a deterministic fake key."""
    private_key = derive_ec_private(seed, curve)
    public_key = private_key.public_key()
    sslib_key = SSlibKey.from_crypto(
        public_key, scheme=ECDSA_SHA2_NISTP256
    )
    return {
        "seed": seed,
        "curve": curve,
        "public_key_pem": public_pem(public_key),
        "keyid_default": sslib_key.keyid,
        "spki_sha256": spki_sha256_hex(public_key),
        "note": "Fake hardware key: private material is derived in-memory from seed only.",
    }


def approval_snapshot(key_material: dict, approval_id: str, approved_at: str) -> dict:
    return {
        "approval_id": approval_id,
        "approved_at": approved_at,
        "seed": key_material["seed"],
        "curve": key_material["curve"],
        "public_key_pem": key_material["public_key_pem"],
        "keyid_default": key_material["keyid_default"],
        "spki_sha256": key_material["spki_sha256"],
    }


def token_block(serial: str) -> dict:
    return {
        "label": LABEL,
        "serial": serial,
        "pin": PIN,
        "pkcs11_module": "memory://hw-recheck",
        "name_only_log": LABEL,
        "note": "The label/name is the only identity the old logs printed.",
    }


def handle_block() -> dict:
    return {
        "scheme": "hsm",
        "keyid": KEYID,
        "curve": "SECP256R1",
        "uri": URI,
    }


def build_state_01() -> dict:
    key = key_record("fb-58350/state-01-original-recovered/keyid-2/v1")
    return {
        "record_kind": "fake_hardware_state",
        "schema_version": "1.0",
        "state_id": "state-01-original-recovered",
        "report_file": "scenario_01_original_recovered.json",
        "title_zh": "假硬件状态一：从已有硬件句柄恢复出原来的批准公钥",
        "conclusion_code": "RECOVERED_ORIGINAL_KEY",
        "created_at": CREATED_AT,
        "model": "hw_recheck.memory_pkcs11.MemoryHsmService (in-memory PKCS#11 service model)",
        "token": token_block("FAKE-HSM-58350-01"),
        "handle": handle_block(),
        "keys": [
            {
                "keyid": KEYID,
                "role": "active",
                "label": "SECP256R1",
                **key,
            }
        ],
        "approved_identity": approval_snapshot(
            key, "approval-58350-a1-original", "2026-11-20T09:00:00Z"
        ),
        "events": [
            {
                "seq": 1,
                "at": "2026-11-20T09:00:00Z",
                "type": "token_provisioned",
                "detail_zh": "内存假令牌初始化，label 设为发布者 HSM 名字。",
            },
            {
                "seq": 2,
                "at": "2026-11-20T09:05:00Z",
                "type": "key_generated",
                "keyid": KEYID,
                "spki_sha256": key["spki_sha256"],
                "detail_zh": "在 slot keyid=2 生成 P-256 密钥对并导入发布者批准记录。",
            },
            {
                "seq": 3,
                "at": CREATED_AT,
                "type": "handle_recovery",
                "detail_zh": "签名程序凭 URI 中的 label/keyid 从已有句柄恢复。",
            },
        ],
        "faults": {
            "identity_read_failures": 0,
            "private_lookup_failures": 0,
        },
        "expected": {
            "construction": "MATCH",
            "import": "MATCH",
            "first_signing_verified_by_approved": True,
            "conclusion": "恢复原键：实际消费的是已批准公钥",
        },
    }


def build_state_02() -> dict:
    old_key = key_record(
        "fb-58350/state-02-explicit-rotation/keyid-2/v1-original"
    )
    new_key = key_record(
        "fb-58350/state-02-explicit-rotation/keyid-2/v2-rotated"
    )

    rotation_id = "rotation-58350-02"
    rotated_at = "2026-12-01T10:30:00Z"
    authorizer = "release-manager@example.invalid"
    statement_message = (
        "hw-recheck/rotation-v1|"
        f"{rotation_id}|{old_key['keyid_default']}|{new_key['spki_sha256']}|"
        f"{rotated_at}|{authorizer}"
    )
    old_private = derive_ec_private(old_key["seed"], "SECP256R1")
    authorization_der = old_private.sign(
        statement_message.encode("utf-8"), ec.ECDSA(hashes.SHA256())
    )
    authorization_hex = authorization_der.hex()

    return {
        "record_kind": "fake_hardware_state",
        "schema_version": "1.0",
        "state_id": "state-02-explicit-rotation",
        "report_file": "scenario_02_explicit_rotation.json",
        "title_zh": "假硬件状态二：同名句柄上发生明确的密钥轮换",
        "conclusion_code": "EXPLICIT_ROTATION_CONFIRMED",
        "created_at": CREATED_AT,
        "model": "hw_recheck.memory_pkcs11.MemoryHsmService (in-memory PKCS#11 service model)",
        "token": token_block("FAKE-HSM-58350-02"),
        "handle": handle_block(),
        "keys": [
            {
                "keyid": KEYID,
                "role": "active_on_device_after_rotation",
                "label": "SECP256R1",
                **new_key,
            }
        ],
        "previous_approved_identity": approval_snapshot(
            old_key, "approval-58350-a1-old", "2026-11-20T09:00:00Z"
        ),
        "new_approved_identity": approval_snapshot(
            new_key, "approval-58350-a2-rotated", CREATED_AT
        ),
        "rotation": {
            "rotation_id": rotation_id,
            "reason": "计划内密钥轮换：同一令牌、同一 label 与 keyid 槽位重新生成密钥",
            "rotated_at": rotated_at,
            "authorizer": authorizer,
            "old_keyid_default": old_key["keyid_default"],
            "new_keyid_default": new_key["keyid_default"],
            "old_spki_sha256": old_key["spki_sha256"],
            "new_spki_sha256": new_key["spki_sha256"],
            "statement_message": statement_message,
            "signer_keyid": old_key["keyid_default"],
            "authorization_signature_der_hex": authorization_hex,
            "signature_scheme": "ecdsa-sha2-nistp256 (DER)",
            "detail_zh": (
                "轮换声明由轮换前的已批准私钥签名；发布者验签并核对新指纹后，"
                "把批准钉扎更新为新公钥。"
            ),
        },
        "events": [
            {
                "seq": 1,
                "at": "2026-11-20T09:00:00Z",
                "type": "token_provisioned",
                "detail_zh": "与状态一同名的令牌 label，旧批准键 K1 曾在 slot 2。",
            },
            {
                "seq": 2,
                "at": rotated_at,
                "type": "key_rotated",
                "keyid": KEYID,
                "old_spki_sha256": old_key["spki_sha256"],
                "new_spki_sha256": new_key["spki_sha256"],
                "detail_zh": "slot 2 内密钥被重新生成为 K2；label/keyid/URI 均未变化。",
            },
            {
                "seq": 3,
                "at": rotated_at,
                "type": "rotation_authorized",
                "rotation_id": rotation_id,
                "detail_zh": "旧批准键对轮换声明签名，授权本次轮换。",
            },
            {
                "seq": 4,
                "at": CREATED_AT,
                "type": "handle_recovery_with_stored_approval",
                "detail_zh": "签名程序仍用旧 URI+旧批准公钥恢复句柄。",
            },
        ],
        "faults": {
            "identity_read_failures": 0,
            "private_lookup_failures": 0,
        },
        "expected": {
            "construction_vs_old_approval": "MISMATCH",
            "rotation_statement_valid": True,
            "imported_matches_rotated_key": True,
            "old_approved_verifies_first_signature": False,
            "device_current_verifies_first_signature": True,
            "post_reapproval_approved_verifies": True,
            "conclusion": "明确轮换：识别漂移、验证轮换授权、重新批准新键",
        },
    }


def build_state_03() -> dict:
    key = key_record("fb-58350/state-03-identity-unconfirmed/keyid-2/v1")
    return {
        "record_kind": "fake_hardware_state",
        "schema_version": "1.0",
        "state_id": "state-03-identity-unconfirmed",
        "report_file": "scenario_03_identity_unconfirmed.json",
        "title_zh": "假硬件状态三：句柄名字可解析但当前身份无法确认",
        "conclusion_code": "IDENTITY_UNCONFIRMED_PENDING",
        "created_at": CREATED_AT,
        "model": "hw_recheck.memory_pkcs11.MemoryHsmService (in-memory PKCS#11 service model)",
        "token": token_block("FAKE-HSM-58350-03"),
        "handle": handle_block(),
        "keys": [
            {
                "keyid": KEYID,
                "role": "present_but_unreadable_during_outage",
                "label": "SECP256R1",
                **key,
            }
        ],
        "approved_identity": approval_snapshot(
            key, "approval-58350-a3", "2026-11-20T09:00:00Z"
        ),
        "events": [
            {
                "seq": 1,
                "at": "2026-11-20T09:00:00Z",
                "type": "token_provisioned",
                "detail_zh": "同名令牌与批准键 K3 已登记。",
            },
            {
                "seq": 2,
                "at": CREATED_AT,
                "type": "backend_degraded",
                "detail_zh": (
                    "内存服务模拟 PKCS#11 设备错误：令牌可按 label 找到、"
                    "会话可打开，但公钥/私钥对象读取始终失败。"
                ),
            },
        ],
        "faults": {
            "identity_read_failures": -1,
            "private_lookup_failures": -1,
            "failure_class": "HardwareUnavailable",
            "detail_zh": (
                "硬件服务短时/持续不可用：CKR_DEVICE_ERROR 式故障，"
                "当前公钥无法读取，身份不能确认"
            ),
        },
        "flaky_demo": {
            "fail_first_identity_reads": 2,
            "then_recover": True,
            "detail_zh": "同一身份材料下前两次读取失败（标记待核对），第三次恢复一致。",
        },
        "expected": {
            "construction": "PENDING_VERIFICATION",
            "import": "PENDING_VERIFICATION",
            "first_signing": "PENDING_VERIFICATION",
            "conclusion": "无法确认当前身份：结果待核对，不得声称消费批准公钥",
        },
    }


def main() -> int:
    STATES_DIR.mkdir(parents=True, exist_ok=True)
    states = [build_state_01(), build_state_02(), build_state_03()]
    filenames = [
        "state_01_original_recovered.json",
        "state_02_explicit_rotation.json",
        "state_03_identity_unconfirmed.json",
    ]
    for state, filename in zip(states, filenames):
        path = STATES_DIR / filename
        path.write_text(
            json.dumps(state, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {path.relative_to(_EXAMPLE_DIR.parent.parent)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
