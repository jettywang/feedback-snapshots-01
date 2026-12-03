# recovery_lab — Sigstore 签发中断恢复演练台

纯本地、无网络的三场景证据演练，配合仓库根目录 `RECOVERY_RUNBOOK.md` 使用。

- `evidence.py`：原子写、fsync 追加式 JSONL 台账、摘要与规范化 JSON。
- `doubles.py`：`LocalSigningService`（ECDSA+本地 CA 证书）、`LocalRekor`
  （Merkle 日志/包含证明/Checkpoint/SET、409 冲突、retrieve、丢回执故障）、
  `LocalTSA`（RFC3161 风格签名时间令牌）。
- `pipeline.py`：`RecoveryPipeline` 阶段化幂等编排、`diagnose()` 恢复决策、
  `verify_request()` 独立密码学核对。
- `demo.py`：四场景端到端驱动，生成 `runs/latest/` 下的 `EVENT_ORDER.md`、
  `result.json`、`REPORT.md`、`summary.json`。
- `inspect.py`：值班诊断 CLI。

```sh
# 运行全部场景（退出码 0 = 自检与验证全过）
.venv/bin/python -m recovery_lab.demo

# 查看某个中断场景的恢复判断
.venv/bin/python -m recovery_lab.inspect recovery_lab/runs/latest/02-receipt-lost

# 自检
.venv/bin/python -m pytest -q -o addopts= test/unit/test_recovery_lab.py
```

设计与真实 `sigstore/sign.py`、`sigstore/_internal/rekor/client.py`、
`sigstore/_internal/timestamp.py`、`sigstore/models.py`、`sigstore/_cli.py`
的阶段顺序和回执语义对应，详见 `../RECOVERY_RUNBOOK.md` 第 2 节。
