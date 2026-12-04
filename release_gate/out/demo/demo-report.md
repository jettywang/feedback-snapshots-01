# 发布门禁值班演练报告（FB-20261205-WORK-58481）

- 生成时间：2026-12-05T03:44:51+08:00
- 环境：Python 3.12.11；license-expression 30.4.4
- 固定声明：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 机制：词表判断（能否识别）与项目授权（政策+批准台账）分库保存；登记词表不授予 WITH 组合许可；词表切换后用当前版本复核上一份结论与旧批准。

## 值班看板

| 阶段 | 项目门禁 | 词表版本 | 词表判断 | 授权判断 | 门禁 | 值班动作 | 机器标签 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 第一轮(批准前) | internal-acme | company-registry@1.0.0 | 缺词条 ACME-LOCAL-EULA-1.0 | 未进入授权评估 | 阻断 | 补词表 | MISSING_VOCABULARY |
| 第一轮(批准前) | partner-co | partner-vocab-2026-11@2026.11 | 缺词条 ACME-LOCAL-EULA-1.0 | 未进入授权评估 | 阻断 | 补词表 | MISSING_VOCABULARY |
| 第二轮(批准后) | internal-acme | company-registry@1.1.0 | 已识别（company-registry@1.1.0） | 获准（approval:APR-2026-1205-WITH 授权） | 放行 | 放行 | AUTHORIZED |
| 第二轮(批准后) | partner-co | partner-vocab-2026-11@2026.11 | 缺词条 ACME-LOCAL-EULA-1.0 | 未进入授权评估 | 阻断 | 补词表 | MISSING_VOCABULARY |
| 词表切换复核 | internal-acme | 1.1.0 | 当前版本复核 | 解析通过，但 WITH 组合未获准 | — | 按复核结论处置 | PRIOR_RESOLVED_TO_COMBO_DENIED |
| 词表切换复核 | partner-co | 2026.11 | 当前版本复核 | 仍缺词条：词表不能识别该标识 | — | 按复核结论处置 | PRIOR_HELD_MISSING_VOCAB |
| 旧批准复核 | internal-acme | 1.1.0 | 同键同角色 | 旧批准范围授权 | 可继续 | 继续(限裸声明) | OLD_APPROVAL_CONTINUES |
| 旧批准×WITH范围 | internal-acme | v2 当前词表 | 组合可解析 | 范围不匹配 | 不可覆盖 | 凭新例外批准 | SCOPE_MISMATCH |
| 动作分类对照 | partner-co | partner-vocab-2026-11@2026.11 | 缺词条 ACME-LOCAL-EULA-1.0 | 未进入授权评估 | 阻断 | 补词表 | MISSING_VOCABULARY |
| 动作分类对照 | internal-acme | company-registry@1.1.0 | 已识别（company-registry@1.1.0） | 组合未获准 | 阻断 | 重新确认 | COMBO_NOT_APPROVED |
| 动作分类对照 | internal-acme(hard-deny) | company-registry@1.1.0 | 已识别（company-registry@1.1.0） | 组合未获准 | 阻断 | 停止发布 | COMBO_NOT_APPROVED |

## 各次门禁明细

### DEC-R1-internal-acme · internal-acme · MISSING_VOCABULARY

- 声明：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 词表：`company-registry@1.0.0` （`sha256:cf383677dab989e3b78075366badebef4172d4ae501db45fae95d9ba54d87ddd`）；政策 `pol-internal-2026-12-01`
- 规范化解析：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 未知词条：ACME-LOCAL-EULA-1.0
- 判定：**仍缺词条：词表不能识别该标识**
- 值班动作：**补词表：登记缺失词条并切换当前词表后复核重跑**
- 门禁：BLOCK
  - 阻断依据：词表 company-registry@1.0.0（sha256:cf383677dab9…）缺少词条：ACME-LOCAL-EULA-1.0；词表判断未通过，授权分支不评估

### DEC-R1-partner-co · partner-co · MISSING_VOCABULARY

- 声明：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 词表：`partner-vocab-2026-11@2026.11` （`sha256:d67ef31f0bc4a19ccb9fa4fffce1e3a87e38cc5a054ce16c1d45a7bca85baec5`）；政策 `pol-partner-2026-11-15`
- 规范化解析：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 未知词条：ACME-LOCAL-EULA-1.0
- 判定：**仍缺词条：词表不能识别该标识**
- 值班动作：**补词表：登记缺失词条并切换当前词表后复核重跑**
- 门禁：BLOCK
  - 阻断依据：词表 partner-vocab-2026-11@2026.11（sha256:d67ef31f0bc4…）缺少词条：ACME-LOCAL-EULA-1.0；词表判断未通过，授权分支不评估

### DEC-R2-internal-acme · internal-acme · AUTHORIZED

- 声明：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 词表：`company-registry@1.1.0` （`sha256:c38ab520667256a289557dfed22878877afb6abfc20c30bcf6aebc047f6bf57d`）；政策 `pol-internal-2026-12-01`
- 规范化解析：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 未知词条：无
- 判定：**词表与项目授权均通过**
- 值班动作：**放行：门禁通过，可进入发布**
- 门禁：PASS
  - 单元 `ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`（with_combo）：获准，依据 `approval:APR-2026-1205-WITH`；命中项目 internal-acme 的有效例外批准 APR-2026-1205-WITH

### DEC-R2-partner-co · partner-co · MISSING_VOCABULARY

- 声明：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 词表：`partner-vocab-2026-11@2026.11` （`sha256:d67ef31f0bc4a19ccb9fa4fffce1e3a87e38cc5a054ce16c1d45a7bca85baec5`）；政策 `pol-partner-2026-11-15`
- 规范化解析：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 未知词条：ACME-LOCAL-EULA-1.0
- 判定：**仍缺词条：词表不能识别该标识**
- 值班动作：**补词表：登记缺失词条并切换当前词表后复核重跑**
- 门禁：BLOCK
  - 阻断依据：词表 partner-vocab-2026-11@2026.11（sha256:d67ef31f0bc4…）缺少词条：ACME-LOCAL-EULA-1.0；词表判断未通过，授权分支不评估

### TAXONOMY-1-ADD-VOCAB · partner-co · MISSING_VOCABULARY

- 声明：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 词表：`partner-vocab-2026-11@2026.11` （`sha256:d67ef31f0bc4a19ccb9fa4fffce1e3a87e38cc5a054ce16c1d45a7bca85baec5`）；政策 `pol-partner-2026-11-15`
- 规范化解析：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 未知词条：ACME-LOCAL-EULA-1.0
- 判定：**仍缺词条：词表不能识别该标识**
- 值班动作：**补词表：登记缺失词条并切换当前词表后复核重跑**
- 门禁：BLOCK
  - 阻断依据：词表 partner-vocab-2026-11@2026.11（sha256:d67ef31f0bc4…）缺少词条：ACME-LOCAL-EULA-1.0；词表判断未通过，授权分支不评估

### TAXONOMY-2-RECONFIRM · internal-acme · COMBO_NOT_APPROVED

- 声明：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 词表：`company-registry@1.1.0` （`sha256:c38ab520667256a289557dfed22878877afb6abfc20c30bcf6aebc047f6bf57d`）；政策 `pol-internal-2026-12-01`
- 规范化解析：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 未知词条：无
- 判定：**解析通过，但 WITH 组合未获准**
- 值班动作：**重新确认：取得/核对 WITH 例外批准后再跑**
- 门禁：BLOCK
  - 单元 `ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`（with_combo）：未获准；常规许可授权只覆盖不带 WITH 例外的裸表达式；ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0 是独立组合，项目 internal-acme 台账中没有匹配的有效例外批准
  - 阻断依据：常规许可授权只覆盖不带 WITH 例外的裸表达式；ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0 是独立组合，项目 internal-acme 台账中没有匹配的有效例外批准

### TAXONOMY-3-STOP · internal-acme · COMBO_NOT_APPROVED

- 声明：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 词表：`company-registry@1.1.0` （`sha256:c38ab520667256a289557dfed22878877afb6abfc20c30bcf6aebc047f6bf57d`）；政策 `pol-internal-2026-12-01`
- 规范化解析：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 未知词条：无
- 判定：**解析通过，但 WITH 组合未获准**
- 值班动作：**停止发布：项目策略明示禁止该组合**
- 门禁：BLOCK
  - 单元 `ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`（with_combo）：未获准；项目 internal-acme 的例外组合策略为 hard_deny：策略明示禁止 ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0，任何词表登记或批准都不能放行
  - 阻断依据：项目 internal-acme 的例外组合策略为 hard_deny：策略明示禁止 ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0，任何词表登记或批准都不能放行

## 复核记录（当前词表版本）

### prior_decision: DEC-R1-internal-acme — `PRIOR_RESOLVED_TO_COMBO_DENIED`

- 项目：`internal-acme`；范围：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 上一份结论：`MISSING_VOCABULARY` → 当前：`COMBO_NOT_APPROVED`
- 切换词表后用当前版本 company-registry@1.1.0（sha256:c38ab5206672…）复核 DEC-R1-internal-acme：缺失词条 ['ACME-LOCAL-EULA-1.0'] 已被登记词表接受，声明现在解析为 'ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0'；但项目常规许可只覆盖不带例外的表达式，该 WITH 组合在例外批准打开前判定为“解析通过但组合不获准”。词表更新只改变识别结论，不赋予组合授权；值班动作从“补词表”转为“重新确认例外”。

### prior_decision: DEC-R1-partner-co — `PRIOR_HELD_MISSING_VOCAB`

- 项目：`partner-co`；范围：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 上一份结论：`MISSING_VOCABULARY` → 当前：`MISSING_VOCABULARY`
- 用当前词表 partner-vocab-2026-11@2026.11 复核上一份结论 DEC-R1-partner-co：仍缺词条 ['ACME-LOCAL-EULA-1.0']，原“补词表”结论保持有效——该项目门禁绑定的词表快照尚未包含新标识。

### old_approval: APR-2025-1107-OLD — `OLD_APPROVAL_CONTINUES`

- 项目：`internal-acme`；范围：`ACME-LOCAL-EULA-1.0`
- 上一份结论：`None` → 当前：`OLD_APPROVAL_CONTINUES`
- 旧批准 APR-2025-1107-OLD 用当前词表 company-registry@1.1.0（指纹 sha256:c38ab5206672…）复核通过：同一规范键 ACME-LOCAL-EULA-1.0 仍被识别为普通许可（非例外），且仍在项目常规许可清单内。结论：该旧批准可以继续，但其范围仅限不带 WITH 例外的裸声明 'ACME-LOCAL-EULA-1.0'。

### scope_check: APR-2025-1107-OLD::WITH — `SCOPE_MISMATCH`

- 项目：`internal-acme`；范围：`ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0`
- 上一份结论：`None` → 当前：`SCOPE_MISMATCH`
- 旧批准范围核对：APR-2025-1107-OLD 是常规裸许可批准（ACME-LOCAL-EULA-1.0，无例外），而待发布声明是 ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0 的组合；旧批准不覆盖该组合，即使它本身仍可继续用于裸声明，WITH 组合也必须凭打开的例外批准放行。

