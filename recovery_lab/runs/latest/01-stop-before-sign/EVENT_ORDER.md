# 事件顺序：场景 A：签名前停止

- 场景目录：`01-stop-before-sign`
- 制品 SHA-256：`5dcc16a5ac5ea926093ce47b72b23ff9d6af1d2ce107d3aa4d28b61eb5f7e62f`
- 故障计划：`before_sign（签名生成前注入进程停止）`
- 首次尝试：interrupted（SimulatedCrash）
- 证据诊断：**RESTART_FROM_SIGN** 签名前停止：整条签发可安全重来
- 恢复后独立验证：全部通过

## 合并事件时间线（客户端台账 + 三个服务台账，按单调时钟排序）

| # | UTC 时间 | 证据来源 | 事件 | 关键证据 |
| --- | --- | --- | --- | --- |
| 1 | 16:30:07.378 | 客户端证据台账 | 打开签发请求并绑定原制品 | request_id=SR-8bcb3f0795fc4729 artifact=app-1.2.3.bin sha256=5dcc16a5ac5ea926093ce47b… |
| 2 | 16:30:07.378 | 客户端证据台账 | 计算原制品 SHA-256 身份 | sha256=5dcc16a5ac5ea926093ce47b72b23ff9… |
| 3 | 16:30:07.379 | 客户端证据台账 | ★ 故障注入：阶段边界停止 | point=before_sign 故障计划：签名生成前停止进程 |
| 4 | 16:30:07.381 | 客户端证据台账 | ── 值班恢复：新管线（模拟新进程）接手同一请求 ── | request_id=SR-8bcb3f0795fc4729 值班人依据诊断用同一 request_id 重试（新管线对象，磁盘证据共享） |
| 5 | 16:30:07.382 | 签名服务台账 | 签名服务：签发签名+叶子证书 | signature_id=SIG-17deb9eaecdc4d30 request=SR-8bcb3f0795fc4729 |
| 6 | 16:30:07.382 | 客户端证据台账 | 签名生成：客户端确认签名材料 | signature_id=SIG-17deb9eaecdc4d30 request=SR-8bcb3f0795fc4729 |
| 7 | 16:30:07.382 | 时间服务台账 | TSA 替身：签发时间令牌 | token_id=TSA-c4552c1c1c2a4e39 imprint=3a1dc65e6898904076b62879… |
| 8 | 16:30:07.383 | 客户端证据台账 | 时间服务：取得并持久化 TSA 令牌 | token_id=TSA-c4552c1c1c2a4e39 imprint=3a1dc65e6898904076b62879… |
| 9 | 16:30:07.383 | 客户端证据台账 | 透明日志：提交 hashedrekord 请求 | entry_key=5248252119035c427f3def42… |
| 10 | 16:30:07.383 | 透明日志台账 | Rekor 替身：条目 durable 受理 | uuid=aa426b087a784894ae06… log_index=0 entry_key=5248252119035c427f3d… |
| 11 | 16:30:07.384 | 客户端证据台账 | 日志回执核对通过并落盘 | uuid=aa426b087a784894ae06… index=0 source=submit |
| 12 | 16:30:07.384 | 客户端证据台账 | 登记：该请求消费了此回执 | uuid=aa426b087a784894ae06… index=0 source=submit |
| 13 | 16:30:07.385 | 客户端证据台账 | 完整 bundle 原子落盘 | bundle=app-1.2.3.bin.lab-bundle.json sha256=ac5587fdf82ac1a4b7afd367… |
| 14 | 16:30:07.389 | 客户端证据台账 | ── 重复调用：验证回执识别与幂等 ── | request_id=SR-8bcb3f0795fc4729 同一请求再次调用，应命中已消费回执且不增加服务记录 |
| 15 | 16:30:07.389 | 客户端证据台账 | 复用已持久化的签名材料 | signature_id=SIG-17deb9eaecdc4d30 source=durable_signing_material |
| 16 | 16:30:07.389 | 客户端证据台账 | 复用已持久化的 TSA 令牌 | token_id=TSA-c4552c1c1c2a4e39 |
| 17 | 16:30:07.390 | 客户端证据台账 | 重复调用：复用已消费回执 | uuid=aa426b087a784894ae06… |
| 18 | 16:30:07.391 | 客户端证据台账 | 完整 bundle 原子落盘 | bundle=app-1.2.3.bin.lab-bundle.json sha256=ac5587fdf82ac1a4b7afd367… |

## 可核对断言

- [PASS] 恢复后 bundle 独立验证全部通过
- [PASS] 重复调用后 bundle 验证仍全部通过
- [PASS] 重复调用产出同一 bundle（哈希一致） — ac5587fdf82ac1a4 vs ac5587fdf82ac1a4
- [PASS] 恢复后诊断为 BUNDLE_COMPLETE — BUNDLE_COMPLETE

## 恢复结论

**恢复判断：`RESTART_FROM_SIGN`（签名前停止）。** 台账只到 `request_opened`/`artifact_hashed`/`fault_injected`，签名服务、日志、时间服务均无本请求记录；原制品与请求的关联已落盘。值班人核对制品 SHA-256 与 `request.json` 一致后，可直接用同一 request_id 重跑管线——签名服务对该 request_id 的首次签发会正常发生，日志不会出现重复条目。
