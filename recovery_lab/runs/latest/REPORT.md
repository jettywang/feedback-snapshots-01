# Sigstore 签发路径恢复演练报告（本地替身）

- 生成时间：2026-12-03T16:30:07.460822+00:00
- 运行环境：Python 3.12.11 / cryptography 50.0.2
- 证据目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261204-0000/jobs/58369/workspace/recovery_lab/runs/latest`
- 全部自检断言：通过
- 全部 bundle 独立验证：通过

## 恢复判断总表

| 场景 | 故障注入 | 首次尝试 | 首次尝试后证据诊断 | 恢复/重复后验证 | 签名台账 | 日志条目 | TSA 令牌 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 场景 A：签名前停止 | before_sign（签名生成前注入进程停止） | interrupted/SimulatedCrash | `RESTART_FROM_SIGN` | 通过 | 1 | 1 | 1 |
| 场景 B：日志受理后丢回执 | log_receipt_lost（Rekor durable 提交后丢弃回执） | interrupted/ReceiptResponseLost | `RECOVER_LOG_RECEIPT` | 通过 | 1 | 1 | 1 |
| 场景 C：完整成功 | 无故障 | completed | `BUNDLE_COMPLETE` | 通过 | 1 | 1 | 1 |
| 反例对照：丢回执后换新请求重签（错误恢复） | R1 日志受理后丢回执；随后用新 request_id=R2 重新签名提交 | interrupted/ReceiptResponseLost | `RECOVER_LOG_RECEIPT` | 通过 | 2 | 2 | 2 |

## 三种情形的核对结论

1. **签名前停止（01）**：`RESTART_FROM_SIGN`。无任何服务侧签发记录，制品-请求关联已在 `client/requests/<id>/request.json` 与台账中；核对摘要后同请求重试，最终签名/日志/TSA 各 1 条记录。
2. **日志受理后丢回执（02）**：`RECOVER_LOG_RECEIPT`。Rekor 台账已有条目，客户端按材料指纹 retrieve 取回同一 UUID 回执并消费登记；恢复与重复调用后日志仍为 1 条，bundle 哈希与首次恢复结果一致。
3. **完整成功（03）**：`BUNDLE_COMPLETE`。事件链闭合，重复调用复用已消费回执，bundle 哈希不变、服务计数不增。

## 反例：错误重试的代价（04）

丢回执后若不按 request_id/材料关联恢复，而是为同一制品新开请求重新签名，日志会出现第二个不同 UUID/entry_key 的条目，R1 的已受理条目成为无 bundle 引用的孤儿。这就是“签名前停止”与“日志受理后丢回执”不能共用同一重试结论的可核对证据。

## 证据文件索引

- `01-stop-before-sign/EVENT_ORDER.md` — 场景 A：签名前停止 的合并事件顺序与断言
- `01-stop-before-sign/result.json` — 完整诊断、验证明细与计数
- bundle 产物：`app-1.2.3.bin.lab-bundle.json`（位于 `01-stop-before-sign/out/`）
- `02-receipt-lost/EVENT_ORDER.md` — 场景 B：日志受理后丢回执 的合并事件顺序与断言
- `02-receipt-lost/result.json` — 完整诊断、验证明细与计数
- bundle 产物：`app-1.2.3.bin.lab-bundle.json`（位于 `02-receipt-lost/out/`）
- `03-success/EVENT_ORDER.md` — 场景 C：完整成功 的合并事件顺序与断言
- `03-success/result.json` — 完整诊断、验证明细与计数
- bundle 产物：`app-1.2.3.bin.lab-bundle.json`（位于 `03-success/out/`）
- `04-naive-retry-contrast/EVENT_ORDER.md` — 反例对照：丢回执后换新请求重签（错误恢复） 的合并事件顺序与断言
- `04-naive-retry-contrast/result.json` — 完整诊断、验证明细与计数
- bundle 产物：`app-1.2.3.bin.lab-bundle.json`（位于 `04-naive-retry-contrast/out/`）

## 复现命令

```sh
.venv/bin/python -m recovery_lab.demo
.venv/bin/python -m pytest -q -o addopts= test/unit/test_recovery_lab.py
```

更完整的值班处置流程与真实 sigstore 代码映射见仓库根目录 `RECOVERY_RUNBOOK.md`。
