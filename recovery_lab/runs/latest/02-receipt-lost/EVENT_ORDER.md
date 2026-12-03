# 事件顺序：场景 B：日志受理后丢回执

- 场景目录：`02-receipt-lost`
- 制品 SHA-256：`5dcc16a5ac5ea926093ce47b72b23ff9d6af1d2ce107d3aa4d28b61eb5f7e62f`
- 故障计划：`log_receipt_lost（Rekor durable 提交后丢弃回执）`
- 首次尝试：interrupted（ReceiptResponseLost）
- 证据诊断：**RECOVER_LOG_RECEIPT** 日志受理后丢回执：取回既有回执并重建 bundle
- 恢复后独立验证：全部通过

## 合并事件时间线（客户端台账 + 三个服务台账，按单调时钟排序）

| # | UTC 时间 | 证据来源 | 事件 | 关键证据 |
| --- | --- | --- | --- | --- |
| 1 | 16:30:07.399 | 客户端证据台账 | 打开签发请求并绑定原制品 | request_id=SR-4bd986393e164fb0 artifact=app-1.2.3.bin sha256=5dcc16a5ac5ea926093ce47b… |
| 2 | 16:30:07.399 | 客户端证据台账 | 计算原制品 SHA-256 身份 | sha256=5dcc16a5ac5ea926093ce47b72b23ff9… |
| 3 | 16:30:07.400 | 签名服务台账 | 签名服务：签发签名+叶子证书 | signature_id=SIG-ec92634d46e74b32 request=SR-4bd986393e164fb0 |
| 4 | 16:30:07.400 | 客户端证据台账 | 签名生成：客户端确认签名材料 | signature_id=SIG-ec92634d46e74b32 request=SR-4bd986393e164fb0 |
| 5 | 16:30:07.400 | 时间服务台账 | TSA 替身：签发时间令牌 | token_id=TSA-8825d6ed9aef4aa7 imprint=ea885b05dd0eec095b30459a… |
| 6 | 16:30:07.401 | 客户端证据台账 | 时间服务：取得并持久化 TSA 令牌 | token_id=TSA-8825d6ed9aef4aa7 imprint=ea885b05dd0eec095b30459a… |
| 7 | 16:30:07.401 | 客户端证据台账 | 透明日志：提交 hashedrekord 请求 | entry_key=3369f3c6b69704d791d5ce2a… |
| 8 | 16:30:07.401 | 透明日志台账 | Rekor 替身：条目 durable 受理 | uuid=b59fedf6a3574a068b44… log_index=0 entry_key=3369f3c6b69704d791d5… |
| 9 | 16:30:07.402 | 客户端证据台账 | ★ 日志已提交但回执丢失/受理未知 | commit_ref=b59fedf6a3574a068b44a13f5a3aeacf950447c86d4b45aea36ed392fef90fee [receipt-lost@rekor] 服务端已提交(b59fedf6a3574a068b44a13f5a3aeacf950447c86d4b45aea36ed392fef90fee)，客户端未收到回执 （替身按故障计划在提交确认返回前丢回执） |
| 10 | 16:30:07.405 | 客户端证据台账 | ── 值班恢复：新管线（模拟新进程）接手同一请求 ── | request_id=SR-4bd986393e164fb0 值班人依据诊断用同一 request_id 重试（新管线对象，磁盘证据共享） |
| 11 | 16:30:07.406 | 客户端证据台账 | 复用已持久化的签名材料 | signature_id=SIG-ec92634d46e74b32 source=durable_signing_material |
| 12 | 16:30:07.406 | 客户端证据台账 | 复用已持久化的 TSA 令牌 | token_id=TSA-8825d6ed9aef4aa7 |
| 13 | 16:30:07.407 | 客户端证据台账 | 日志回执核对通过并落盘 | uuid=b59fedf6a3574a068b44… index=0 source=retrieve |
| 14 | 16:30:07.407 | 客户端证据台账 | 登记：该请求消费了此回执 | uuid=b59fedf6a3574a068b44… index=0 source=retrieve |
| 15 | 16:30:07.408 | 客户端证据台账 | 完整 bundle 原子落盘 | bundle=app-1.2.3.bin.lab-bundle.json sha256=25fd5e512d83263f26ccee90… |
| 16 | 16:30:07.411 | 客户端证据台账 | ── 重复调用：验证回执识别与幂等 ── | request_id=SR-4bd986393e164fb0 同一请求再次调用，应命中已消费回执且不增加服务记录 |
| 17 | 16:30:07.411 | 客户端证据台账 | 复用已持久化的签名材料 | signature_id=SIG-ec92634d46e74b32 source=durable_signing_material |
| 18 | 16:30:07.412 | 客户端证据台账 | 复用已持久化的 TSA 令牌 | token_id=TSA-8825d6ed9aef4aa7 |
| 19 | 16:30:07.412 | 客户端证据台账 | 重复调用：复用已消费回执 | uuid=b59fedf6a3574a068b44… |
| 20 | 16:30:07.413 | 客户端证据台账 | 完整 bundle 原子落盘 | bundle=app-1.2.3.bin.lab-bundle.json sha256=25fd5e512d83263f26ccee90… |

## 可核对断言

- [PASS] 恢复后 bundle 独立验证全部通过
- [PASS] 重复调用后 bundle 验证仍全部通过
- [PASS] 重复调用产出同一 bundle（哈希一致） — 25fd5e512d83263f vs 25fd5e512d83263f
- [PASS] 恢复后诊断为 BUNDLE_COMPLETE — BUNDLE_COMPLETE

## 恢复结论

**恢复判断：`RECOVER_LOG_RECEIPT`（日志受理后丢回执）。** 签名材料与 TSA 令牌已持久化，Rekor 台账中存在同一 entry_key 的条目（含 UUID/log_index/包含证明/SET），但客户端没有 `receipt_consumed`。恢复时先按签名材料指纹 `retrieve`（或重放提交收 409+Location）取回**同一个 UUID** 的回执，验 Merkle/Checkpoint/SET 后重建 bundle；恢复与重复调用后日志条目数保持 1，证明没有重复提交。
