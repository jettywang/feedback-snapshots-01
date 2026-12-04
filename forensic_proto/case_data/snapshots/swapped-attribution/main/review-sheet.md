# 依赖审查单 FB-20261205-WORK-58477（分支 main，交换例外归属后）

- 分支位置：`main`
- 文档角色：修订快照；相对 baseline 只交换 `Forensic-Demo-Exception` 的归属：
  第一行由 `MIT WITH Forensic-Demo-Exception` 改为
  `Apache-2.0 WITH Forensic-Demo-Exception`
- 其余行（含单独的裸许可 `MIT` 与 `BSD-3-Clause`）保持不变

```license-expr
Apache-2.0 WITH Forensic-Demo-Exception
MIT
BSD-3-Clause
```

## 登记项与旧批准对应关系

- 组件 `widget-core`：交换后表达式为 `Apache-2.0 WITH Forensic-Demo-Exception`。
- 组件 `plain-util`：裸许可 `MIT` 仍然单独出现，旧批准号 `APR-002` 仍应有效。
- 组件 `c-parser`：`BSD-3-Clause`，旧批准号 `APR-004` 仍应有效。

> 预期对账结果：旧批准 `APR-001`（`MIT WITH Forensic-Demo-Exception` @ main）
> 在当前原文中不再有对应配对，应被报告定位为失效批准；`APR-002` 的裸许可依据不变。
