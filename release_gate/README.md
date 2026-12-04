# 发布门禁值班原型：区分未知词条与显式拒绝（FB-20261205-WORK-58481）

面向“许可证检查上发布门禁”的值班场景，基于本仓库 **license-expression 30.4.4 的真实
词法解析、严格 `WITH` 角色校验、AST 遍历与规范化渲染** 构建的可重跑原型。原型不自行
解析表达式：所有“能不能识别 / 组合长什么样 / 例外配给哪个许可”的事实都来自
`license_expression`；本包只把**词表判断**与**项目实际授权**两条证据链分库保存、对账、
复核，并把值班动作收敛为三类：**补词表 / 重新确认例外 / 停止发布**。

固定演练声明（全程唯一，两个项目各跑同一字符串）：

```
ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0
```

- `ACME-LOCAL-EULA-1.0`：一个普通的公司自有本地标识。演练开始时公司登记词表
  `company-registry@1.0.0` 未收录它 → 解析器只能产出临时符号，`unknown_license_keys`
  报告缺词条；值班补登后词表升到 `1.1.0`（内容指纹变化），同一声明解析无未知词条。
- `Classpath-exception-2.0`：标准 `WITH` 例外（词表中 `is_exception=true`），两个词表
  快照都收录。
- 项目常规许可清单（`internal-acme` 的 `regular_licenses`）虽然包含该本地标识，但
  **常规授权只覆盖不带 `WITH` 例外的裸表达式**；`LOCAL WITH EXCEPTION` 是另一个组合，
  必须命中项目台账里的有效例外批准。登记词表这个动作本身不授予该组合。

## 一键复跑（评审入口）

在仓库根目录（本文件的上一级）执行：

```sh
./release_gate/run_demo.sh
```

脚本优先使用仓库自带 `.venv/bin/python`（已可编辑安装本仓库与 pytest），否则回退
`python3` 并设置 `PYTHONPATH=src` 与仓库根。脚本把下面 8 个阶段作为**独立 CLI 进程**
顺序执行，每步都把证据写入 `release_gate/out/demo/state/`（JSON），最后跑独立校验与
pytest。最近一次完整运行：`verify 26/26 通过`、`13 passed`，完整终端记录见
`release_gate/out/demo-run.log`。

也可以单命令跑完整叙事（进程内编排，产物相同）：

```sh
.venv/bin/python -m release_gate.cli demo
```

分步命令（均支持 `--case/--state/--out` 覆盖路径，默认指向本包 `case_data/` 与
`out/demo/`）：

```sh
.venv/bin/python -m release_gate.cli init-state --force
.venv/bin/python -m release_gate.cli vocab-show --vocab company-registry --key ACME-LOCAL-EULA-1.0
.venv/bin/python -m release_gate.cli gate-run --project internal-acme --round r1
.venv/bin/python -m release_gate.cli gate-run --project partner-co  --round r1
.venv/bin/python -m release_gate.cli vocab-register --key ACME-LOCAL-EULA-1.0 --role license \
    --alias "ACME Local EULA 1.0"
.venv/bin/python -m release_gate.cli recheck
.venv/bin/python -m release_gate.cli approval-grant --project internal-acme \
    --approval-id APR-2026-1205-WITH
.venv/bin/python -m release_gate.cli gate-run --project internal-acme --round r2
.venv/bin/python -m release_gate.cli gate-run --project partner-co  --round r2
.venv/bin/python -m release_gate.cli dashboard
.venv/bin/python -m release_gate.cli report
.venv/bin/python -m release_gate.cli verify
.venv/bin/python -m pytest -q -o addopts= tests/test_release_gate.py
```

`gate-run --strict-exit` 会在门禁 BLOCK 时以退出码 `2` 结束，便于接入 CI；默认退出码
`0`，判定结果以结构化标签输出。

## 终端如何区分三种结果

日志与看板对每次运行都打印稳定机器标签与中文判读：

| 终端标签 | 含义 | 触发的值班动作 | 本演练中的出现位置 |
| --- | --- | --- | --- |
| `[TAG=MISSING_VOCABULARY]` | 语法可解析，但词表缺少规范词条（识别证据失败） | **补词表**：登记/同步对应词表并切版本后用当前版本复核重跑 | 第一轮两个项目；第二轮 `partner-co`（冻结词表 `partner-vocab-2026-11` 始终未收新标识，**这次仍缺词条**） |
| `[TAG=COMBO_NOT_APPROVED]` | 词表已通过、严格解析成功，但 `WITH` 组合不在常规许可范围且无匹配例外批准 | **重新确认例外**：核对/打开项目级例外批准后再跑 | 补登后 `recheck` 对 `DEC-R1-internal-acme` 的当前复核；动作对照探针 `TAXONOMY-2-RECONFIRM` |
| `[TAG=COMBO_NOT_APPROVED]` + `【停止发布】` | 同一解析产物在 `hard_deny` 策略姿态下被明示禁止 | **停止发布**：批准台账也不能覆盖 | 动作对照探针 `TAXONOMY-3-STOP`（`internal-acme.with_combo_policy("hard_deny")`） |
| `[TAG=AUTHORIZED]` | 词表与授权均通过，证据指向具体批准 | **放行** | 打开 `APR-2026-1205-WITH` 后的第二轮 `internal-acme`（依据 `approval:APR-2026-1205-WITH`） |
| `OLD_APPROVAL_CONTINUES` | 旧批准用当前词表复核：同规范键、同角色、政策仍覆盖 | 旧批准**可继续**（仅限其登记的裸声明范围） | `recheck` 中 `APR-2025-1107-OLD`（裸许可） |
| `SCOPE_MISMATCH` | 旧裸许可批准的范围不覆盖当前 `WITH` 声明 | 不能凭旧批准放行组合，需新例外批准 | `recheck` 中 `APR-2025-1107-OLD::WITH` |

“旧批准何时可以继续”的判定条件（代码见 `release_gate/engine.py:_recheck_old_approval`）：

1. 用**当前版本**词表（运行时 `company-registry@1.1.0`，带 sha256 内容指纹）严格解析旧
   批准登记的表达式，无未知词条、无语法/角色错误；
2. 解析出的规范键/角色与台账记录的 `license_key/exception_key` 一致（检测规范漂移/例外
   错绑，测试 `test_old_approval_drift_is_detected_on_recheck` 会篡改台账验证）；
3. 该裸标识仍在项目当前 `regular_licenses` 清单内。

三条同时满足才输出 `OLD_APPROVAL_CONTINUES`；任一不满足分别落到
`OLD_APPROVAL_STALE_VOCAB` / `OLD_APPROVAL_DRIFT` / `OLD_APPROVAL_POLICY_WITHDRAWN`。
此外，旧批准是 `grant_kind=regular_license` 且 `exception_key=null`，对
`... WITH Classpath-exception-2.0` 的范围核对必然是 `SCOPE_MISMATCH`——旧批准可继续
用于裸声明 `ACME-LOCAL-EULA-1.0`，但不延伸到 WITH 组合。

## 证据分库与数据流

```
case_data/（离线、确定性夹具，只读输入）
├── scenario.json                         # 任务配方：固定声明、ID、预期序列、处置表
├── vocabulary/
│   ├── company-registry-v1.json          # 公司登记词表 1.0.0（无本地标识，7 条）
│   └── partner-vocab-2026-11.json       # 合作项目冻结词表快照 2026.11（5 条，无本地标识）
├── projects/
│   ├── internal-acme.json                # 内部门禁：词表 track-registry（跟踪运行时登记词表）
│   └── partner-co.json                   # 合作门禁：词表 pinned-file（绑定冻结快照）
└── ledger/approvals.seed.json             # 授权台账种子：旧裸批准 APR-2025-1107-OLD

out/demo/state/（每次 run_demo.sh 重置的运行时证据，JSON 写入→可被后续进程重读）
├── vocab/company-registry.json           # 从 v1 复制；vocab-register 后变为 1.1.0（含指纹链）
├── ledger/approvals.json                 # 种子旧批准 + 新授予 APR-2026-1205-WITH
├── decisions.json                        # 四次门禁结论（R1×2、R2×2，含词表指纹与判定）
└── rechecks.json                         # 四条当前版本复核记录（上一份结论×2 + 旧批准 + 范围）

out/demo/（报告与校验产物）
├── demo-report.md / demo-report.json     # 完整叙事报告（看板+逐次明细+复核记录）
├── dashboard.md / dashboard.json         # 值班看板
└── verification.json                      # verify 的 26 项独立检查结果
out/demo-run.log                          # 一键脚本完整终端记录
```

两条证据链在代码中也严格分离：

- `release_gate/vocabulary.py`：词表加载、sha256 内容指纹、版本递增、用
  `license_expression.Licensing(symbols=...)` 构建真实解析器；门禁先用
  `unknown_license_keys()` 做识别判断。
- `release_gate/policy.py`：遍历库产出的 AST（`LicenseSymbol` /
  `LicenseWithExceptionSymbol` / AND / OR），按项目 `regular_licenses` 与项目级
  有效批准求值。裸许可命中常规清单只授权裸节点；WITH 节点必须命中
  `Approval.matches_combo(project_id, license_key, exception_key)`。AND 需全部分支
  获准，OR 任一充分授权分支即可（双许可选择语义）。
- `release_gate/engine.py`：编排“两轮 × 两项目 + 补词表 + 复核 + 授予一项批准”的顺序；
  `recheck_all()` 从磁盘重读上一份 `decisions.json` 与当前词表/台账，用当前版本重算。
- `release_gate/stores.py`：三类 JSON 存储的读写，跨 CLI 进程持久化。
- `release_gate/report.py`：终端分块、中文看板（按东亚宽度对齐）、Markdown 报告。
- `release_gate/verify.py`：**独立校验器**。预期来自 `scenario.json`/硬编码配方而非实现
  自证；另用 `license_expression` 直接从原始词表夹具构建 `Licensing` 做库契约探针，并用
  校验器自带的配对谓词重读 `approvals.json` 核对项目作用域，最后做决策/复核日志的写入
  重读断言。

## 需求对照（评审可逐条复查）

| 任务要求 | 落地位置 | 可观测证据 |
| --- | --- | --- |
| 普通本地标识先是未知，再加入登记词表 | `run_demo.sh` 阶段 1/3；`vocabulary.py:register_entry` | `demo-run.log:14-24`（UNKNOWN）与 `:50-66`（1.1.0 REGISTERED、指纹变化） |
| 声明使用该标识的 WITH 例外；常规许可只覆盖不带例外的表达式 | `model.DECLARATION`；`policy.py:_evaluate_unit` 的 plain/with_combo 分支 | 日志阶段 3 复核 `COMBO_NOT_APPROVED`；`tests/test_release_gate.py::test_vocab_acceptance_alone_does_not_grant_combo` |
| 词表判断与项目实际授权分别保存 | `case_data/vocabulary/` vs `case_data/projects/` + `ledger/`；`stores.py` | `out/demo/state/` 下词表、政策（case_data）、台账三个独立 JSON |
| 切换词表后用当前版本复核上一份结论 | `engine.recheck_all`；CLI `recheck` | `rechecks.json` 中 `PRIOR_RESOLVED_TO_COMBO_DENIED` 与 `PRIOR_HELD_MISSING_VOCAB` |
| 同一声明按两个项目实际门禁各执行一遍 | `run_demo.sh` 阶段 2（R1）与阶段 6（R2）；两个 `projects/*.json` 各自绑定词表/政策 | `decisions.json` 四条记录；看板前四行 |
| 打开一项例外批准后再跑 | 阶段 5 `approval-grant`（仅 `APR-2026-1205-WITH`，scope=internal-acme+精确配对） | R2 internal `AUTHORIZED`（依据该批准）；R2 partner 仍缺词条 |
| 终端区分仍缺词条 / 解析通过但组合不获准 / 旧批准何时可继续 | `report.py` 标签与看板；`engine._recheck_old_approval` | `out/demo-run.log` 中 `MISSING_VOCABULARY`（partner R2）、`COMBO_NOT_APPROVED`（复核/对照）、`OLD_APPROVAL_CONTINUES` + `SCOPE_MISMATCH` |
| 值班人知道补词表、重新确认还是停止发布 | `model.ACTION_ZH`、看板“值班动作”列、`taxonomy_probes` 三姿态 | 看板 11 行覆盖三类动作；`verify` 末尾三个 taxonomy 检查 |

## 测试与校验

```sh
# 原型 13 个 pytest 用例（含全场景序列、报告落盘、独立 verify、词表生命周期、
# 授权不随词表授予、项目作用域、旧批准漂移篡改检测、hard-deny、AND/OR 语义、CLI 退出码）
.venv/bin/python -m pytest -q -o addopts= tests/test_release_gate.py

# 上游基线不受影响（未修改 src/license_expression 任何文件）
.venv/bin/python -m pytest -q -o addopts= tests/test_license_expression.py

# 26 项独立校验（可重复运行，使用临时工作目录，不污染 out/demo/state）
.venv/bin/python -m release_gate.cli verify
```

设计上刻意避免“用同一解析器产物自证”：测试与 `verify` 的预期裁决是按任务配方硬编码的
（期望序列见 `case_data/scenario.json:expected_sequence` 与 `tests/test_release_gate.py`
断言），并包含篡改台账规范键后旧批准必须判 `DRIFT` 的变异式检查。
