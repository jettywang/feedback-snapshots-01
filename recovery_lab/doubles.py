"""Sigstore 签发路径的三个本地替身服务。

与真实服务的对应关系（见 RECOVERY_RUNBOOK.md 的阶段映射表）：

==============================  ============================================
本地替身                         真实 Sigstore 组件
==============================  ============================================
``LocalSigningService``         本地 ECDSA 签名（``Signer.sign_artifact``
                                的 ``private_key.sign``）+ Fulcio 签发的
                                短期叶子证书（``FulcioClient`` + SCT）
``LocalRekor``                  Rekor v1 透明日志：``POST /api/v1/log/entries``
                                提交、409+Location 去重、
                                ``POST /entries/retrieve`` 按材料检索、
                                含 inclusion proof / checkpoint / SET 的回执
``LocalTSA``                    RFC3161 TSA：对签名字节的 SHA-256 imprint
                                签发时间令牌（``TimestampAuthorityClient``）
==============================  ============================================

每个服务在自己的 ``state_dir`` 下持久化密钥与 JSONL 台账：即使编排进程
“重启”（演练中表现为用同一目录新建管线对象），服务仍能认出自己已经
签发/受理过的状态。所有回执都带密码学材料，可用独立验签逻辑核对。
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.x509.oid import NameOID

from recovery_lab.errors import EntryConflict, ReceiptResponseLost
from recovery_lab.evidence import (
    JsonlLedger,
    atomic_write_bytes,
    b64d,
    b64e,
    canonical_json,
    sha256_hex,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# 通用密钥/证书工具
# ---------------------------------------------------------------------------


def _load_or_create_ec_key(path: Path) -> ec.EllipticCurvePrivateKey:
    """加载 PEM 私钥；不存在则生成 P-256 并原子落盘。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        assert isinstance(key, ec.EllipticCurvePrivateKey)
        return key
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    atomic_write_bytes(path, pem)
    return key


def _self_signed_cert(
    key: ec.EllipticCurvePrivateKey,
    *,
    common_name: str,
    days: int = 365,
    is_ca: bool,
) -> x509.Certificate:
    """生成自签名 X.509 证书（演练用根 CA 或服务身份证书）。"""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(minutes=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=None), critical=True
        )
    )
    if not is_ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("lab-sigstore.local")]),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256())


def _cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _verify_ecdsa_prehashed(
    public_key: ec.EllipticCurvePublicKey,
    digest: bytes,
    signature_der: bytes,
) -> bool:
    """验证对“已预处理 SHA-256 摘要”的 ECDSA 签名（与 sigstore 的 Prehashed 用法一致）。"""
    try:
        public_key.verify(signature_der, digest, ec.ECDSA(Prehashed(hashes.SHA256())))
        return True
    except Exception:  # noqa: BLE001 - 验签失败统一返回 False
        return False


# ---------------------------------------------------------------------------
# 签名服务替身：本地签名 + 本地 Fulcio 式短期证书
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IssuedSignature:
    """签名服务一次签发的可确认状态。"""

    signature_id: str
    request_id: str
    artifact_sha256: str
    signature_der: bytes
    leaf_cert_pem: str
    ca_cert_pem: str
    issued_at: str

    def signature_b64(self) -> str:
        return b64e(self.signature_der)

    def to_material(self) -> dict[str, Any]:
        """序列化为客户端持久化的 signing-material.json。"""
        return {
            "schema": "recovery-lab/signing-material/v1",
            "signature_id": self.signature_id,
            "request_id": self.request_id,
            "artifact_sha256": self.artifact_sha256,
            "signature_b64": b64e(self.signature_der),
            "leaf_cert_pem": self.leaf_cert_pem,
            "ca_cert_pem": self.ca_cert_pem,
            "issued_at": self.issued_at,
        }


class LocalSigningService:
    """记录每一次签名签发；同一 request_id + 制品摘要重复调用返回同一签发。"""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ledger = JsonlLedger(self.state_dir / "signer-ledger.jsonl")
        self._ca_key = _load_or_create_ec_key(self.state_dir / "ca-key.pem")
        ca_cert_path = self.state_dir / "ca-cert.pem"
        if ca_cert_path.exists():
            self.ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        else:
            self.ca_cert = _self_signed_cert(
                self._ca_key, common_name="Lab Sigstore Root CA", is_ca=True
            )
            atomic_write_bytes(ca_cert_path, _cert_pem(self.ca_cert).encode("ascii"))
        self.ca_cert_pem = _cert_pem(self.ca_cert)

    def _find_record(self, request_id: str, artifact_sha256: str) -> dict[str, Any] | None:
        for record in reversed(self.ledger.read_all()):
            if (
                record.get("kind") == "signature_issued"
                and record.get("request_id") == request_id
                and record.get("artifact_sha256") == artifact_sha256
            ):
                return record
        return None

    def issue(self, *, request_id: str, artifact_sha256_hex: str) -> IssuedSignature:
        """为 ``request_id`` 对制品摘要签发 ECDSA 签名并附带短期叶子证书。

        重复调用（同一请求的重试）会识别并返回台账中已有的签发，而不是
        生成第二份签名——这对应“重复调用可识别自己消费的回执”。
        """
        existing = self._find_record(request_id, artifact_sha256_hex)
        if existing is not None:
            return IssuedSignature(
                signature_id=existing["signature_id"],
                request_id=request_id,
                artifact_sha256=artifact_sha256_hex,
                signature_der=b64d(existing["signature_b64"]),
                leaf_cert_pem=existing["leaf_cert_pem"],
                ca_cert_pem=existing["ca_cert_pem"],
                issued_at=existing["issued_at"],
            )

        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [x509.NameAttribute(NameOID.COMMON_NAME, f"lab-signer-{request_id[:16]}")]
                )
            )
            .issuer_name(self.ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(minutes=1))
            .not_valid_after(datetime.now(UTC) + timedelta(hours=1))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("lab-signer.local")]),
                critical=False,
            )
            .sign(self._ca_key, hashes.SHA256())
        )

        digest = bytes.fromhex(artifact_sha256_hex)
        signature_der = leaf_key.sign(
            digest, ec.ECDSA(Prehashed(hashes.SHA256()))
        )
        signature_id = f"SIG-{uuid.uuid4().hex[:16]}"
        issued_at = utc_now_iso()
        record = self.ledger.append(
            "signature_issued",
            signature_id=signature_id,
            request_id=request_id,
            artifact_sha256=artifact_sha256_hex,
            signature_b64=b64e(signature_der),
            leaf_cert_pem=_cert_pem(leaf_cert),
            ca_cert_pem=self.ca_cert_pem,
            key_algorithm="ECDSA-P256-SHA256(prehashed)",
            issued_at=issued_at,
        )
        return IssuedSignature(
            signature_id=signature_id,
            request_id=request_id,
            artifact_sha256=artifact_sha256_hex,
            signature_der=signature_der,
            leaf_cert_pem=_cert_pem(leaf_cert),
            ca_cert_pem=self.ca_cert_pem,
            issued_at=record["ts"],
        )

    def verify_issued(
        self,
        *,
        leaf_cert_pem: str,
        artifact_sha256_hex: str,
        signature_der: bytes,
        ca_cert_pem: str | None = None,
    ) -> tuple[bool, list[str]]:
        """独立验证叶子证书链与制品签名，返回 (是否通过, 检查明细)。"""
        checks: list[str] = []
        leaf_cert = x509.load_pem_x509_certificate(leaf_cert_pem.encode("ascii"))
        ca_pem = ca_cert_pem or self.ca_cert_pem
        ca_cert = x509.load_pem_x509_certificate(ca_pem.encode("ascii"))

        ca_sig_ok = _verify_cert_signature(leaf_cert, ca_cert)
        checks.append(f"叶子证书由 Lab Root CA 签发: {'通过' if ca_sig_ok else '失败'}")
        if not ca_sig_ok:
            return False, checks

        now = datetime.now(UTC)
        validity_ok = (
            leaf_cert.not_valid_before_utc <= now <= leaf_cert.not_valid_after_utc
        )
        checks.append(f"叶子证书在有效期内: {'通过' if validity_ok else '失败'}")
        if not validity_ok:
            return False, checks

        sig_ok = _verify_ecdsa_prehashed(
            leaf_cert.public_key(),  # type: ignore[arg-type]
            bytes.fromhex(artifact_sha256_hex),
            signature_der,
        )
        checks.append(f"制品 SHA-256 摘要上的 ECDSA 签名: {'通过' if sig_ok else '失败'}")
        return sig_ok, checks


def _verify_cert_signature(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    """验证证书的签发者签名（演练证书均为 ECDSA-P256）。"""
    issuer_key = issuer.public_key()
    try:
        if isinstance(issuer_key, ec.EllipticCurvePublicKey):
            hash_alg = cert.signature_hash_algorithm
            assert hash_alg is not None
            issuer_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(hash_alg),
            )
            return True
    except Exception:  # noqa: BLE001
        return False
    return False


# ---------------------------------------------------------------------------
# 透明日志替身：追加式 Merkle 日志 + 完整回执
# ---------------------------------------------------------------------------


def compute_entry_key(
    artifact_sha256_hex: str, signature_der: bytes, cert_pem: str
) -> str:
    """计算 hashedrekord 式签发材料指纹。

    真实 Rekor 的 ``/entries/retrieve`` 以“制品哈希 + 签名 + 签名证书”
    识别同一条目（见 ``RekorEntriesRetrieve.post`` 文档）；409 去重也
    基于同一份 proposed entry。这里用规范化三元组的 SHA-256 作为关联键。
    """
    material = {
        "artifact_sha256": artifact_sha256_hex,
        "signature_b64": b64e(signature_der),
        "cert_pem_sha256": sha256_hex(cert_pem.encode("ascii")),
    }
    return sha256_hex(canonical_json(material))


def _merkle_pair(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _leaf_hash(leaf_data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf_data).digest()


def _merkle_proof(leaf_hashes: list[bytes], index: int) -> tuple[list[str], str]:
    """计算 RFC6962 风格包含证明，并返回重建的根哈希（hex）。"""
    proof: list[bytes] = []
    level = list(leaf_hashes)
    idx = index
    while len(level) > 1:
        if idx % 2 == 0:
            sibling = level[idx + 1] if idx + 1 < len(level) else level[idx]
            proof.append(sibling)
        else:
            proof.append(level[idx - 1])
        next_level: list[bytes] = []
        for pos in range(0, len(level), 2):
            if pos + 1 < len(level):
                next_level.append(_merkle_pair(level[pos], level[pos + 1]))
            else:
                next_level.append(level[pos])
        level = next_level
        idx //= 2
    return [item.hex() for item in proof], level[0].hex()


def _verify_merkle_proof(
    leaf_hash_hex: str, index: int, proof_hex: list[str], root_hash_hex: str
) -> bool:
    current = bytes.fromhex(leaf_hash_hex)
    idx = index
    for sibling_hex in proof_hex:
        sibling = bytes.fromhex(sibling_hex)
        if idx % 2 == 0:
            current = _merkle_pair(current, sibling)
        else:
            current = _merkle_pair(sibling, current)
        idx //= 2
    return current.hex() == root_hash_hex


class LocalRekor:
    """本地 Rekor 替身：受理即 durable 提交，回执含包含证明/检查点/SET。"""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ledger = JsonlLedger(self.state_dir / "rekor-ledger.jsonl")
        self._log_key = _load_or_create_ec_key(self.state_dir / "log-key.pem")
        self.log_id_hex = sha256_hex(
            self._log_key.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        self._records = [
            record
            for record in self.ledger.read_all()
            if record.get("kind") == "entry_committed"
        ]

    @property
    def entry_count(self) -> int:
        return len(self._records)

    def _receipt_from_record(self, record: dict[str, Any]) -> dict[str, Any]:
        return record["receipt"]

    def get(self, uuid: str) -> dict[str, Any]:
        """按条目 UUID 取回执（模拟 ``GET /api/v1/log/entries/<uuid>``）。"""
        for record in self._records:
            receipt = record["receipt"]
            if receipt["uuid"] == uuid:
                return json.loads(json.dumps(receipt))
        raise KeyError(f"rekor entry not found: {uuid}")

    def retrieve(self, entry_key: str) -> dict[str, Any] | None:
        """按签发材料指纹检索现存条目，返回最旧一条（模拟 /entries/retrieve）。"""
        matches = [
            record["receipt"]
            for record in self._records
            if record["receipt"]["entry_key"] == entry_key
        ]
        if not matches:
            return None
        oldest = min(matches, key=lambda item: item["log_index"])
        return json.loads(json.dumps(oldest))

    def submit(
        self,
        *,
        request_id: str,
        artifact_sha256_hex: str,
        signature_der: bytes,
        cert_pem: str,
        proposed_body: dict[str, Any],
        drop_receipt: bool = False,
    ) -> dict[str, Any]:
        """提交 hashedrekord 条目。

        * 相同 ``entry_key`` 已存在 -> 抛 ``EntryConflict``（对应 409+Location）；
        * ``drop_receipt=True`` 时条目先 durable 入账，再抛
          ``ReceiptResponseLost``（模拟受理后回执丢失）。
        """
        entry_key = compute_entry_key(artifact_sha256_hex, signature_der, cert_pem)
        existing = self.retrieve(entry_key)
        if existing is not None:
            raise EntryConflict(existing["uuid"])

        log_index = len(self._records)
        entry_uuid = f"{uuid.uuid4().hex}{uuid.uuid4().hex}"
        integrated_time = int(time.time())
        body_b64 = b64e(canonical_json(proposed_body))
        leaf_data = canonical_json(
            {"entry_key": entry_key, "body_b64": body_b64, "request_id": request_id}
        )
        leaf_hash = _leaf_hash(leaf_data)

        leaf_hashes = [
            bytes.fromhex(record["receipt"]["leaf_hash_hex"]) for record in self._records
        ]
        leaf_hashes.append(leaf_hash)
        proof_hashes, root_hash = _merkle_proof(leaf_hashes, log_index)

        checkpoint_envelope = (
            f"lab-rekor-checkpoint/1\n{b64e(bytes.fromhex(root_hash))}\n"
        ).encode("utf-8")
        checkpoint_sig = self._log_key.sign(
            checkpoint_envelope, ec.ECDSA(hashes.SHA256())
        )

        set_payload = canonical_json(
            {
                "body": body_b64,
                "integratedTime": integrated_time,
                "logID": self.log_id_hex,
                "logIndex": log_index,
            }
        )
        set_signature = self._log_key.sign(set_payload, ec.ECDSA(hashes.SHA256()))

        receipt: dict[str, Any] = {
            "schema": "recovery-lab/rekor-receipt/v1",
            "uuid": entry_uuid,
            "log_index": log_index,
            "log_id_hex": self.log_id_hex,
            "integrated_time": integrated_time,
            "integrated_time_iso": utc_now_iso(),
            "entry_key": entry_key,
            "request_id": request_id,
            "artifact_sha256": artifact_sha256_hex,
            "signature_b64": b64e(signature_der),
            "cert_pem": cert_pem,
            "proposed_body": proposed_body,
            "body_b64": body_b64,
            "leaf_hash_hex": leaf_hash.hex(),
            "inclusion_proof": {
                "log_index": log_index,
                "root_hash_hex": root_hash,
                "tree_size": log_index + 1,
                "hashes": proof_hashes,
                "checkpoint_envelope_b64": b64e(checkpoint_envelope),
                "checkpoint_signature_b64": b64e(checkpoint_sig),
            },
            "signed_entry_timestamp_b64": b64e(set_signature),
            "set_payload_b64": b64e(set_payload),
        }

        self.ledger.append(
            "entry_committed",
            uuid=entry_uuid,
            log_index=log_index,
            entry_key=entry_key,
            request_id=request_id,
            artifact_sha256=artifact_sha256_hex,
            receipt=receipt,
        )
        self._records.append(self.ledger.read_all()[-1])

        if drop_receipt:
            raise ReceiptResponseLost(
                service="rekor",
                commit_ref=entry_uuid,
                detail="（替身按故障计划在提交确认返回前丢回执）",
            )
        return json.loads(json.dumps(receipt))

    def verify_receipt(self, receipt: dict[str, Any]) -> tuple[bool, list[str]]:
        """独立核对回执：Merkle 包含证明、检查点签名、SET 签名。"""
        checks: list[str] = []
        proof = receipt["inclusion_proof"]
        merkle_ok = _verify_merkle_proof(
            receipt["leaf_hash_hex"],
            int(proof["log_index"]),
            proof["hashes"],
            proof["root_hash_hex"],
        )
        checks.append(f"Merkle 包含证明重建根哈希: {'通过' if merkle_ok else '失败'}")

        checkpoint_envelope = b64d(proof["checkpoint_envelope_b64"])
        checkpoint_sig = b64d(proof["checkpoint_signature_b64"])
        cp_ok = self._verify_raw_sha256(
            self._log_key.public_key(), checkpoint_envelope, checkpoint_sig
        )
        root_line = checkpoint_envelope.decode("utf-8").splitlines()[1].strip()
        root_matches = root_line == b64e(bytes.fromhex(proof["root_hash_hex"]))
        checks.append(
            f"Checkpoint 签名与根哈希一致: {'通过' if cp_ok and root_matches else '失败'}"
        )

        set_payload = b64d(receipt["set_payload_b64"])
        set_sig = b64d(receipt["signed_entry_timestamp_b64"])
        set_ok = self._verify_raw_sha256(self._log_key.public_key(), set_payload, set_sig)
        checks.append(f"Signed Entry Timestamp (SET) 签名: {'通过' if set_ok else '失败'}")

        expected_set = canonical_json(
            {
                "body": receipt["body_b64"],
                "integratedTime": receipt["integrated_time"],
                "logID": receipt["log_id_hex"],
                "logIndex": receipt["log_index"],
            }
        )
        set_payload_matches = set_payload == expected_set
        checks.append(f"SET 规范化载荷与回执字段一致: {'通过' if set_payload_matches else '失败'}")

        ok = merkle_ok and cp_ok and root_matches and set_ok and set_payload_matches
        return ok, checks

    @staticmethod
    def _verify_raw_sha256(
        public_key: ec.EllipticCurvePublicKey, data: bytes, signature_der: bytes
    ) -> bool:
        try:
            public_key.verify(signature_der, data, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:  # noqa: BLE001
            return False


# ---------------------------------------------------------------------------
# 时间服务替身：对签名字节的 imprint 签发带签名的时间令牌
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TsaToken:
    token_id: str
    request_id: str
    imprint_sha256_hex: str
    nonce_b64: str
    issued_at: str
    token: dict[str, Any]

    def token_b64(self) -> str:
        return b64e(canonical_json(self.token))


class LocalTSA:
    """本地 TSA 替身：每次请求都记录一个可验证的时间令牌。"""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ledger = JsonlLedger(self.state_dir / "tsa-ledger.jsonl")
        self._key = _load_or_create_ec_key(self.state_dir / "tsa-key.pem")
        cert_path = self.state_dir / "tsa-cert.pem"
        if cert_path.exists():
            self.cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        else:
            self.cert = _self_signed_cert(
                self._key, common_name="Lab RFC3161 TSA", is_ca=False, days=3650
            )
            atomic_write_bytes(cert_path, _cert_pem(self.cert).encode("ascii"))
        self.cert_pem = _cert_pem(self.cert)

    def request_timestamp(
        self, *, request_id: str, signature_der: bytes, nonce: bytes | None = None
    ) -> TsaToken:
        """对签名字节计算 SHA-256 imprint 并签发时间令牌（镜像真实 TSA 请求）。"""
        nonce = nonce or uuid.uuid4().bytes
        imprint = sha256_hex(signature_der)
        token_id = f"TSA-{uuid.uuid4().hex[:16]}"
        issued_at = utc_now_iso()
        tst_info = {
            "policy": "1.3.6.1.4.1.99999.1.0-lab",
            "hash_algorithm": "sha256",
            "message_imprint": imprint,
            "nonce_b64": b64e(nonce),
            "serial": token_id,
            "time": issued_at,
        }
        tst_bytes = canonical_json(tst_info)
        signature = self._key.sign(tst_bytes, ec.ECDSA(hashes.SHA256()))
        token = {
            "schema": "recovery-lab/tsa-token/v1",
            "tst_info": tst_info,
            "signature_b64": b64e(signature),
            "tsa_cert_pem": self.cert_pem,
        }
        self.ledger.append(
            "timestamp_issued",
            token_id=token_id,
            request_id=request_id,
            imprint_sha256=imprint,
            nonce_b64=b64e(nonce),
            issued_at=issued_at,
            token=token,
        )
        return TsaToken(
            token_id=token_id,
            request_id=request_id,
            imprint_sha256_hex=imprint,
            nonce_b64=b64e(nonce),
            issued_at=issued_at,
            token=token,
        )

    def verify_token(
        self, token: dict[str, Any], signature_der: bytes
    ) -> tuple[bool, list[str]]:
        """核对时间令牌：imprint 必须等于被时间戳签名的摘要，且 TSA 签名有效。"""
        checks: list[str] = []
        tst_info = token["tst_info"]
        imprint_ok = tst_info["message_imprint"] == sha256_hex(signature_der)
        checks.append(f"TSA imprint 与签名 SHA-256 一致: {'通过' if imprint_ok else '失败'}")
        tst_bytes = canonical_json(tst_info)
        sig_ok = LocalRekor._verify_raw_sha256(
            self._key.public_key(),  # type: ignore[arg-type]
            tst_bytes,
            b64d(token["signature_b64"]),
        )
        checks.append(f"TSA 对 TSTInfo 的签名: {'通过' if sig_ok else '失败'}")
        cert = x509.load_pem_x509_certificate(token["tsa_cert_pem"].encode("ascii"))
        chain_ok = _verify_cert_signature(cert, self.cert) or cert.public_key() == self.cert.public_key()
        checks.append(f"TSA 证书与本地 TSA 身份一致: {'通过' if chain_ok else '失败'}")
        return imprint_ok and sig_ok and chain_ok, checks
