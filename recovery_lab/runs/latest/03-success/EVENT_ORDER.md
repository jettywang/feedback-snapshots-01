# 事件顺序：场景 C：完整成功

- 场景目录：`03-success`
- 制品 SHA-256：`5dcc16a5ac5ea926093ce47b72b23ff9d6af1d2ce107d3aa4d28b61eb5f7e62f`
- 故障计划：`无故障`
- 首次尝试：completed
- 证据诊断：**BUNDLE_COMPLETE** 完整成功：bundle 已保存
- 恢复后独立验证：全部通过

## 合并事件时间线（客户端台账 + 三个服务台账，按单调时钟排序）

| # | UTC 时间 | 证据来源 | 事件 | 关键证据 |
| --- | --- | --- | --- | --- |
| 1 | 16:30:07.422 | 客户端证据台账 | 打开签发请求并绑定原制品 | request_id=SR-e9db1ff86f904f96 artifact=app-1.2.3.bin sha256=5dcc16a5ac5ea926093ce47b… |
| 2 | 16:30:07.422 | 客户端证据台账 | 计算原制品 SHA-256 身份 | sha256=5dcc16a5ac5ea926093ce47b72b23ff9… |
| 3 | 16:30:07.423 | 签名服务台账 | 签名服务：签发签名+叶子证书 | signature_id=SIG-2a3400f3864542a9 request=SR-e9db1ff86f904f96 |
| 4 | 16:30:07.423 | 客户端证据台账 | 签名生成：客户端确认签名材料 | signature_id=SIG-2a3400f3864542a9 request=SR-e9db1ff86f904f96 |
| 5 | 16:30:07.423 | 时间服务台账 | TSA 替身：签发时间令牌 | token_id=TSA-0d303581a42548a3 imprint=510bc99903810b12f848a1bd… |
| 6 | 16:30:07.424 | 客户端证据台账 | 时间服务：取得并持久化 TSA 令牌 | token_id=TSA-0d303581a42548a3 imprint=510bc99903810b12f848a1bd… |
| 7 | 16:30:07.424 | 客户端证据台账 | 透明日志：提交 hashedrekord 请求 | entry_key=320384bf871fb01d4d102fa9… |
| 8 | 16:30:07.424 | 透明日志台账 | Rekor 替身：条目 durable 受理 | uuid=179eb5c02cf0417db55d… log_index=0 entry_key=320384bf871fb01d4d10… |
| 9 | 16:30:07.425 | 客户端证据台账 | 日志回执核对通过并落盘 | uuid=179eb5c02cf0417db55d… index=0 source=submit |
| 10 | 16:30:07.425 | 客户端证据台账 | 登记：该请求消费了此回执 | uuid=179eb5c02cf0417db55d… index=0 source=submit |
| 11 | 16:30:07.426 | 客户端证据台账 | 完整 bundle 原子落盘 | bundle=app-1.2.3.bin.lab-bundle.json sha256=2fa099f3cc5fbbfb0b39119b… |
| 12 | 16:30:07.429 | 客户端证据台账 | ── 值班恢复：新管线（模拟新进程）接手同一请求 ── | request_id=SR-e9db1ff86f904f96 值班人依据诊断用同一 request_id 重试（新管线对象，磁盘证据共享） |
| 13 | 16:30:07.430 | 客户端证据台账 | 复用已持久化的签名材料 | signature_id=SIG-2a3400f3864542a9 source=durable_signing_material |
| 14 | 16:30:07.430 | 客户端证据台账 | 复用已持久化的 TSA 令牌 | token_id=TSA-0d303581a42548a3 |
| 15 | 16:30:07.430 | 客户端证据台账 | 重复调用：复用已消费回执 | uuid=179eb5c02cf0417db55d… |
| 16 | 16:30:07.431 | 客户端证据台账 | 完整 bundle 原子落盘 | bundle=app-1.2.3.bin.lab-bundle.json sha256=2fa099f3cc5fbbfb0b39119b… |
| 17 | 16:30:07.435 | 客户端证据台账 | ── 重复调用：验证回执识别与幂等 ── | request_id=SR-e9db1ff86f904f96 同一请求再次调用，应命中已消费回执且不增加服务记录 |
| 18 | 16:30:07.435 | 客户端证据台账 | 复用已持久化的签名材料 | signature_id=SIG-2a3400f3864542a9 source=durable_signing_material |
| 19 | 16:30:07.436 | 客户端证据台账 | 复用已持久化的 TSA 令牌 | token_id=TSA-0d303581a42548a3 |
| 20 | 16:30:07.436 | 客户端证据台账 | 重复调用：复用已消费回执 | uuid=179eb5c02cf0417db55d… |
| 21 | 16:30:07.437 | 客户端证据台账 | 完整 bundle 原子落盘 | bundle=app-1.2.3.bin.lab-bundle.json sha256=2fa099f3cc5fbbfb0b39119b… |

## 可核对断言

- [PASS] 恢复后 bundle 独立验证全部通过
- [PASS] 重复调用后 bundle 验证仍全部通过
- [PASS] 重复调用产出同一 bundle（哈希一致） — 2fa099f3cc5fbbfb vs 2fa099f3cc5fbbfb
- [PASS] 恢复后诊断为 BUNDLE_COMPLETE — BUNDLE_COMPLETE

## 恢复结论

**恢复判断：`BUNDLE_COMPLETE`（完整成功）。** 四个台账按 请求绑定 → 签名确认 → 时间戳 → 日志受理/回执消费 → bundle_saved 顺序闭合；独立验证全部通过。重复调用命中已消费回执，bundle 哈希不变、各服务记录数不增加。
