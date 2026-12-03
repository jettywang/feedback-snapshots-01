"""Sigstore 签发路径证据链恢复演练台（本地替身，无网络）。

模块映射到 sigstore-python 的真实签发阶段：

* ``recovery_lab.doubles.LocalSigningService`` 对应本地签名 + Fulcio 证书身份
  （``sigstore/sign.py`` 中 ``Signer.sign_artifact`` 的密钥/证书与 ECDSA 签名）；
* ``recovery_lab.doubles.LocalRekor`` 对应透明日志提交与回执
  （``sigstore/_internal/rekor/client.py`` 的 ``RekorEntries.post`` /
  ``RekorEntriesRetrieve.post``，含 409+Location 收敛）；
* ``recovery_lab.doubles.LocalTSA`` 对应 RFC3161 时间服务
  （``sigstore/_internal/timestamp.py`` 的 ``TimestampAuthorityClient``）；
* ``recovery_lab.pipeline.RecoveryPipeline`` 对应
  ``sigstore/sign.py::Signer._finalize_sign`` 的阶段编排与
  ``sigstore/_cli.py`` 的 bundle 落盘。

所有服务都把“已确认状态”追加写入各自的 JSONL 台账；客户端把每个阶段的
确认/未知/恢复事件写入 ``client/events.jsonl``，从而支持按制品身份与请求
关联做证据驱动的重试判断。
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "1.0.0-lab"
