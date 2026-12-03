"""证据原语：时间、摘要、规范化 JSON、原子落盘与追加式 JSONL 台账。

设计要点
--------
* 每个阶段事件都以 append + fsync 写入 JSONL，进程在任意边界被杀都不会
  丢失已确认的历史；
* 关键产物（签名材料、回执、时间戳令牌、bundle）使用同目录临时文件 +
  ``os.replace`` 原子替换，避免“写到一半的 bundle”被误判为完整产物；
* 所有记录同时带 UTC 墙钟时间和 ``time.perf_counter`` 单调计数，便于把
  多个服务各自的台账合并成可核对的全局事件顺序。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    """返回带微秒和时区的 UTC ISO-8601 时间戳。"""
    return datetime.now(UTC).isoformat(timespec="microseconds")


def sha256_hex(data: bytes) -> str:
    """计算字节串的 SHA-256 十六进制摘要。"""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 1 << 20) -> str:
    """流式计算文件的 SHA-256 十六进制摘要（与 sigstore 的流式摘要一致）。"""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def b64e(data: bytes) -> str:
    """标准 base64 编码。"""
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    """标准 base64 解码。"""
    return base64.b64decode(text.encode("ascii"), validate=True)


def canonical_json(obj: Any) -> bytes:
    """确定性 JSON 编码（排序键、无空白、UTF-8），用于台账指纹与签名。

    真实 Sigstore 使用 RFC 8785 (``rfc8785``) 规范化日志条目的 SET 载荷；
    演练台内部的指纹/签名使用等价的确定性编码，且验签双方使用同一函数。
    """
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _fsync_directory(directory: Path) -> None:
    """fsync 目录，保证 rename 等目录项变更落盘（失败在部分平台可忽略）。"""
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """原子写入字节：同目录临时文件 -> fsync -> os.replace -> fsync 目录。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        _fsync_directory(path.parent)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, obj: Any) -> None:
    """原子写入带缩进的 JSON 文本（末尾换行）。"""
    payload = json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    atomic_write_bytes(path, payload.encode("utf-8"))


def read_json(path: Path) -> Any:
    """读取 JSON 文件。"""
    return json.loads(Path(path).read_text(encoding="utf-8"))


class JsonlLedger:
    """追加式 JSONL 台账；每条记录带单调序号、UTC 时间与 perf 计数。"""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self._seq += 1

    def append(self, kind: str, **fields: Any) -> dict[str, Any]:
        """追加一条事件并 fsync，返回写入的记录。"""
        self._seq += 1
        record: dict[str, Any] = {
            "seq": self._seq,
            "ts": utc_now_iso(),
            "perf": time.perf_counter(),
            "kind": kind,
            **fields,
        }
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return record

    def read_all(self) -> list[dict[str, Any]]:
        """读取全部台账记录（跳过空行）。"""
        if not self.path.exists():
            return []
        records: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
        return records

    def kinds(self) -> list[str]:
        """返回全部事件类型（按写入顺序）。"""
        return [record["kind"] for record in self.read_all()]

    def count_kind(self, kind: str) -> int:
        """统计某类事件的条数。"""
        return sum(1 for record in self.read_all() if record["kind"] == kind)
