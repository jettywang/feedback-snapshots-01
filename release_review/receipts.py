"""复核回执与 append-only 台账。

每条导入判定生成一份回执 JSON（``out/receipts/<receipt_id>.json``），
并向 ``out/ledger/receipts.jsonl`` 追加一行。回执带 HMAC-SHA256 自检签名
（本地密钥 ``out/ledger/signing-key.json``），可用 ``verify-ledger``
重新计算签名核对台账完整性。发布人通过 ``query`` 即可查到每次确认对应的
具体本地材料记录、路径、版本与内容哈希。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

LEDGER_NAME = "receipts.jsonl"
KEY_NAME = "signing-key.json"
RECEIPTS_DIRNAME = "receipts"


def canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def new_receipt_id(issued_at: datetime) -> str:
    return "RCP-" + issued_at.strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(4)


def new_run_id(issued_at: datetime) -> str:
    return "RUN-" + issued_at.strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(3)


class ReceiptStore:
    def __init__(self, out_dir: str | Path, *, fresh: bool = False) -> None:
        self.out_dir = Path(out_dir)
        self.ledger_dir = self.out_dir / "ledger"
        self.receipts_dir = self.out_dir / RECEIPTS_DIRNAME
        self.ledger_path = self.ledger_dir / LEDGER_NAME
        self.key_path = self.ledger_dir / KEY_NAME
        if fresh and self.out_dir.exists():
            import shutil

            shutil.rmtree(self.out_dir)
        self.ledger_dir.mkdir(parents=True, exist_ok=True)
        self.receipts_dir.mkdir(parents=True, exist_ok=True)
        self._key: bytes | None = None

    def load_or_create_key(self) -> bytes:
        if self._key is not None:
            return self._key
        if self.key_path.is_file():
            payload = json.loads(self.key_path.read_text(encoding="utf-8"))
            self._key = base64.urlsafe_b64decode(payload["key_b64"])
            return self._key
        key = os.urandom(32)
        payload = {
            "algorithm": "HMAC-SHA256",
            "key_b64": base64.urlsafe_b64encode(key).decode("ascii"),
            "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "note": "本地复核回执自检签名密钥；用于台账篡改自检，不构成跨系统身份认证。",
        }
        self.key_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        self._key = key
        return key

    def sign(self, receipt_without_signature: dict[str, Any]) -> dict[str, Any]:
        key = self.load_or_create_key()
        body = canonical_json(receipt_without_signature)
        digest = hmac.new(key, body, hashlib.sha256).hexdigest()
        receipt = dict(receipt_without_signature)
        receipt["signature"] = {"algorithm": "HMAC-SHA256", "hmac_sha256": digest}
        return receipt

    def issue(self, receipt_without_signature: dict[str, Any]) -> dict[str, Any]:
        receipt = self.sign(receipt_without_signature)
        receipt_id = receipt["receipt_id"]
        receipt_file = self.receipts_dir / f"{receipt_id}.json"
        receipt_file.write_text(
            json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        with self.ledger_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(receipt, ensure_ascii=False) + "\n")
        return receipt

    def read_ledger(self) -> list[dict[str, Any]]:
        if not self.ledger_path.is_file():
            return []
        receipts: list[dict[str, Any]] = []
        for line_number, line in enumerate(
            self.ledger_path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            line = line.strip()
            if not line:
                continue
            try:
                receipts.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"台账第 {line_number} 行不是合法 JSON: {exc}") from exc
        return receipts

    def verify(self) -> tuple[bool, list[str]]:
        messages: list[str] = []
        if not self.ledger_path.is_file():
            return False, ["台账不存在：尚未生成任何回执"]
        key = self.load_or_create_key()
        receipts = self.read_ledger()
        ok = True
        seen_ids: set[str] = set()
        for index, receipt in enumerate(receipts, start=1):
            receipt_id = receipt.get("receipt_id", f"#{index}")
            signature = receipt.get("signature") or {}
            expected = signature.get("hmac_sha256")
            body = {k: v for k, v in receipt.items() if k != "signature"}
            actual = hmac.new(key, canonical_json(body), hashlib.sha256).hexdigest()
            if not expected or not hmac.compare_digest(str(expected), actual):
                ok = False
                messages.append(f"回执 {receipt_id} 签名校验失败")
            receipt_file = self.receipts_dir / f"{receipt_id}.json"
            if not receipt_file.is_file():
                ok = False
                messages.append(f"回执 {receipt_id} 缺少独立回执文件")
            elif json.loads(receipt_file.read_text(encoding="utf-8")) != receipt:
                ok = False
                messages.append(f"回执 {receipt_id} 独立文件与台账内容不一致")
            if receipt_id in seen_ids:
                ok = False
                messages.append(f"回执编号重复: {receipt_id}")
            seen_ids.add(receipt_id)
        messages.append(f"台账共 {len(receipts)} 条回执，签名与文件一致性校验{'通过' if ok else '失败'}")
        return ok, messages


def filter_receipts(
    receipts: Iterable[dict[str, Any]],
    *,
    main: str | None = None,
    record: str | None = None,
    verdict: str | None = None,
    receipt_id: str | None = None,
) -> list[dict[str, Any]]:
    result = list(receipts)
    if receipt_id:
        result = [r for r in result if r.get("receipt_id") == receipt_id]
    if main:
        needle = main.lower()
        result = [
            r for r in result
            if needle in str((r.get("import") or {}).get("main_stylesheet", "")).lower()
        ]
    if verdict:
        result = [r for r in result if r.get("verdict") == verdict]
    if record:
        needle = record.lower()

        def matches(r: dict[str, Any]) -> bool:
            candidates = [
                (r.get("binding") or {}).get("record_id"),
                (r.get("material_record") or {}).get("record_id"),
                ((r.get("confirmed_material") or {}).get("record_id")),
                ((r.get("material_check") or {}).get("resolved_path")),
                ((r.get("material_record") or {}).get("local_path")),
            ]
            return any(candidate and needle in str(candidate).lower() for candidate in candidates)

        result = [r for r in result if matches(r)]
    return result
