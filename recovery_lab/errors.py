"""演练台的异常类型。

异常语义刻意区分“服务端已经提交、客户端不确定”的窗口，这正是事故恢复
判断的核心：异常类型本身就是值班人能看到的第一层证据。
"""

from __future__ import annotations


class RecoveryLabError(Exception):
    """演练台所有受控错误的基类。"""


class SimulatedCrash(RecoveryLabError):
    """在指定阶段边界人为制造的进程停止（对应“签名前停止”等场景）。"""

    def __init__(self, point: str, detail: str) -> None:
        self.point = point
        super().__init__(f"[injected-stop@{point}] {detail}")


class ReceiptResponseLost(RecoveryLabError):
    """服务端已 durable 提交，但回执在返回途中丢失。

    对应真实世界里 Rekor 已受理条目、客户端却遇到网络超时/连接重置/
    进程被杀，因而没有拿到 ``TransparencyLogEntry`` 回执的窗口。
    """

    def __init__(self, service: str, commit_ref: str, detail: str = "") -> None:
        self.service = service
        self.commit_ref = commit_ref
        super().__init__(
            f"[receipt-lost@{service}] 服务端已提交({commit_ref})，"
            f"客户端未收到回执 {detail}".rstrip()
        )


class EntryConflict(RecoveryLabError):
    """日志中已存在相同签发材料的条目（模拟 Rekor HTTP 409 + Location）。"""

    def __init__(self, uuid: str) -> None:
        self.uuid = uuid
        super().__init__(f"[entry-conflict] 相同材料的条目已存在: {uuid}")


class EvidenceMismatch(RecoveryLabError):
    """证据之间的关联校验失败（制品摘要、请求绑定或密码学验证不一致）。"""
