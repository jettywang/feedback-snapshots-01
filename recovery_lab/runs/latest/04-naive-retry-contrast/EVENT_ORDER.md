# 事件顺序：反例对照：丢回执后换新请求重签（错误恢复）

- 场景目录：`04-naive-retry-contrast`
- 制品 SHA-256：`5dcc16a5ac5ea926093ce47b72b23ff9d6af1d2ce107d3aa4d28b61eb5f7e62f`
- 故障计划：`R1 日志受理后丢回执；随后用新 request_id=R2 重新签名提交`
- 首次尝试：interrupted（ReceiptResponseLost）
- 证据诊断：**RECOVER_LOG_RECEIPT** 日志受理后丢回执：取回既有回执并重建 bundle
- 恢复后独立验证：全部通过

## 合并事件时间线（客户端台账 + 三个服务台账，按单调时钟排序）

| # | UTC 时间 | 证据来源 | 事件 | 关键证据 |
| --- | --- | --- | --- | --- |
| 1 | 16:30:07.446 | 客户端证据台账 | 打开签发请求并绑定原制品 | request_id=SR-9a185011728e4bd0 artifact=app-1.2.3.bin sha256=5dcc16a5ac5ea926093ce47b… |
| 2 | 16:30:07.446 | 客户端证据台账 | 计算原制品 SHA-256 身份 | sha256=5dcc16a5ac5ea926093ce47b72b23ff9… |
| 3 | 16:30:07.447 | 签名服务台账 | 签名服务：签发签名+叶子证书 | signature_id=SIG-6cafdcd91a6f49d2 request=SR-9a185011728e4bd0 |
| 4 | 16:30:07.447 | 客户端证据台账 | 签名生成：客户端确认签名材料 | signature_id=SIG-6cafdcd91a6f49d2 request=SR-9a185011728e4bd0 |
| 5 | 16:30:07.447 | 时间服务台账 | TSA 替身：签发时间令牌 | token_id=TSA-d4a7496cba3a4f45 imprint=323550839501e5c491d07e4c… |
| 6 | 16:30:07.448 | 客户端证据台账 | 时间服务：取得并持久化 TSA 令牌 | token_id=TSA-d4a7496cba3a4f45 imprint=323550839501e5c491d07e4c… |
| 7 | 16:30:07.448 | 客户端证据台账 | 透明日志：提交 hashedrekord 请求 | entry_key=d98009cbf5bc9465dfa06405… |
| 8 | 16:30:07.448 | 透明日志台账 | Rekor 替身：条目 durable 受理 | uuid=3c20eedf6eaa4e26bd3f… log_index=0 entry_key=d98009cbf5bc9465dfa0… |
| 9 | 16:30:07.449 | 客户端证据台账 | ★ 日志已提交但回执丢失/受理未知 | commit_ref=3c20eedf6eaa4e26bd3faa90e5ed6ffc80ebbe6c3ada4a1399044308ce562478 [receipt-lost@rekor] 服务端已提交(3c20eedf6eaa4e26bd3faa90e5ed6ffc80ebbe6c3ada4a1399044308ce562478)，客户端未收到回执 （替身按故障计划在提交确认返回前丢回执） |
| 10 | 16:30:07.451 | 客户端证据台账 | 打开签发请求并绑定原制品 | request_id=SR-11b9013e546242dc artifact=app-1.2.3.bin sha256=5dcc16a5ac5ea926093ce47b… |
| 11 | 16:30:07.451 | 客户端证据台账 | 计算原制品 SHA-256 身份 | sha256=5dcc16a5ac5ea926093ce47b72b23ff9… |
| 12 | 16:30:07.451 | 客户端证据台账 | ── 重复调用：验证回执识别与幂等 ── | request_id=SR-11b9013e546242dc 反例：新请求 R2 重新签名提交（而非恢复 R1 回执） |
| 13 | 16:30:07.451 | 签名服务台账 | 签名服务：签发签名+叶子证书 | signature_id=SIG-367637e90e504f01 request=SR-11b9013e546242dc |
| 14 | 16:30:07.452 | 客户端证据台账 | 签名生成：客户端确认签名材料 | signature_id=SIG-367637e90e504f01 request=SR-11b9013e546242dc |
| 15 | 16:30:07.452 | 时间服务台账 | TSA 替身：签发时间令牌 | token_id=TSA-c2819534ee504055 imprint=db10688a7006a5ba68f6f67d… |
| 16 | 16:30:07.452 | 客户端证据台账 | 时间服务：取得并持久化 TSA 令牌 | token_id=TSA-c2819534ee504055 imprint=db10688a7006a5ba68f6f67d… |
| 17 | 16:30:07.453 | 客户端证据台账 | 透明日志：提交 hashedrekord 请求 | entry_key=f13c45b8a10296549919b3dd… |
| 18 | 16:30:07.453 | 透明日志台账 | Rekor 替身：条目 durable 受理 | uuid=d75aeb50b1bb40b29a16… log_index=1 entry_key=f13c45b8a10296549919… |
| 19 | 16:30:07.454 | 客户端证据台账 | 日志回执核对通过并落盘 | uuid=d75aeb50b1bb40b29a16… index=1 source=submit |
| 20 | 16:30:07.454 | 客户端证据台账 | 登记：该请求消费了此回执 | uuid=d75aeb50b1bb40b29a16… index=1 source=submit |
| 21 | 16:30:07.455 | 客户端证据台账 | 完整 bundle 原子落盘 | bundle=app-1.2.3.bin.lab-bundle.json sha256=51fd738aa812194559a24fb4… |

## 可核对断言

- [PASS] R1 中断诊断为 RECOVER_LOG_RECEIPT — RECOVER_LOG_RECEIPT
- [PASS] R2 新请求自身的 bundle 验证通过
- [PASS] 同一制品在日志中产生 2 个不同条目（错误重签的代价） — entries=2
- [PASS] 两个条目的 UUID/材料指纹不同

## 恢复结论

**反例结论：** 同一制品、同一事故里出现了两个互不相干的日志条目：R1（SR-9a185011728…）的条目已受理但没有 bundle 引用，成为孤儿；R2（SR-11b9013e546…）用新密钥新签名生成了第二个条目。这证明“签名前停止”与“日志受理后丢回执”不能用同一种重试结论：前者可直接重来，后者必须先按制品身份+请求关联取回既有回执。
