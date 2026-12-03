# 校验模式发布流程 · 可演练手册（值班版）

> 工单：FB-20261204-WORK-58393
> 场景：团队先把**校验模式**（JSON Schema 规则包）送进仓库，等流水线升级后再用它检查实物配置。
> 本演练用仓库自带的真实 `check-jsonschema` CLI 跑完整发布流程，所有结论都有命令回执和时间戳台账，不做模拟。

## 1. 值班第一原则：分清三件事

值班时最容易混淆的三个状态，判据完全不同：

| 你看到的现象 | 状态 | 判据来源 | 正确动作 |
|---|---|---|---|
| `check-jsonschema` 退出码 `1`，报 `Additional properties ...` / `is a required property` 等 | **配置没过**（实例不合法） | 本次校验的 CLI 输出 + 退出码 | 退回配置作者修配置；**模式本身没问题，不要走模式发布/回滚** |
| 模式已通过元模式，但台账状态是 `pending_review`，没有批准记录 | **模式待审核** | `state/registry.json`、`state/review-queue.json`、ledger 事件 `release-candidate-reviewable` | 评审人审阅元模式回执与对照证据，执行 `approve`；**此模式不得处理正式实例** |
| 指针文件指向该模式，且有 `activated_at` + 对正式实例的核验回执 | **模式已经启用** | `state/active-pointer.json`、ledger 事件 `switch-activated`、`business-results/*.json` | 按启用模式值班；核验失败按配置/模式问题分别处置 |

一句话：**CLI 对实例的退出码回答“这份配置过没过”；台账里的生命周期事件回答“这个模式到了哪一阶段”。** 两份证据链分开记录，绝不互相替代。

## 2. 演练中的四个模式角色 + 一个故障靶

| 角色 | 模式 ID | 文件 | 说明 |
|---|---|---|---|
| 现役模式（旧流水线全局指针） | `prod-baseline` v1.0.0 | `modes/prod-baseline/baseline.mode.json` | 演练开始即服役，规则宽松、允许扩展字段；故障回退的 last-known-good |
| 通过元模式的发布候选 | `release-candidate` v2.0.0-rc1 | `modes/release-candidate/candidate.mode.json` | 收紧规则（闭集 + 生产副本数≥2）；走 待审核→批准→启用→核验 全链路 |
| 项目显式声明的本地模式（A） | `order-standard` v1.4.0 | `modes/local/order-standard.mode.json` | 被 `projects/order-svc/mode-declaration.json` 显式选用；接受同一正式配置 |
| 另一份本地对照模式（B） | `order-strict` v2.0.0-draft | `modes/local/order-strict.mode.json` | 同样通过元模式，但闭集不登记 `owner`；对同一正式配置给出相反结论；**未被任何项目选用** |
| 故障靶 | `faulty-switch` 0.0.9-broken | `modes/fault/faulty-switch.mode.json` | 故意截断的损坏 JSON，元模式门禁必拒，用于切换失败演练 |

元模式有两层，候选/本地模式都要过：

1. **JSON Schema 元模式**：`check-jsonschema --check-metaschema <模式>`，证明模式本身是引擎可执行的合法 Schema；
2. **团队发布元模式**：`meta/mode-bundle.meta.json`，用 `check-jsonschema --schemafile meta/mode-bundle.meta.json <模式>` 校验模式包必须携带 `x-mode-id / x-mode-version / x-mode-owner / x-mode-scope / x-mode-role` 等追责元数据。

> 关键治理含义：**候选通过元模式只代表“有资格被评审”，不等于“可以出正式实例结果”。** 批准、切换、实例核验是三个独立时刻，各自留证。

## 3. 快速开始（一键全流程）

在仓库根目录执行：

```sh
./drills/mode-release/run-drill.sh
```

脚本自动优先使用仓库 `.venv` 里的 `check-jsonschema`（已可编辑安装本仓库）。无需网络、无需额外依赖（编排器只用 Python 标准库）。

每次运行新建证据目录 `drills/mode-release/runs/run-<UTC时间戳>-<随机>/`，并更新 `runs/LATEST`。跑完先看：

- `runs/LATEST` 指向的目录里的 **`DRILL-REPORT.md`**（完整报告）
- `board.md`（值班状态板）
- `discrimination.md`（双本地模式辨认）
- `project-scope-evidence.json`（项目显式选用证据）
- `failover-evidence.json`（切换失败与回退证据）
- `ledger.jsonl`（只追加台账，全部时刻）与 `transcript.log`（每条真实命令与输出）

也可以直接用 venv 的 Python 调编排器：

```sh
.venv/bin/python drills/mode-release/bin/drill.py board
.venv/bin/python drills/mode-release/bin/drill.py discriminate
```

## 4. 分步演练手册（值班人可逐步操作）

> 下列命令均从**仓库根目录**执行；`RUN=$(cat drills/mode-release/runs/LATEST)` 后可用 `drills/mode-release/runs/$RUN` 查看本次产物。
> 想从零分步走：先 `... drill.py init` 建 run，后续子命令默认读取 `runs/LATEST`。

### 步骤 0 · 环境自检

```sh
.venv/bin/check-jsonschema --version          # 期望：check-jsonschema, version 0.40.0
```

### 步骤 1 · 辨认“配置没过”

```sh
.venv/bin/check-jsonschema --color never \
  --schemafile drills/mode-release/modes/prod-baseline/baseline.mode.json \
  drills/mode-release/fixtures/bad-config.json
echo "exit=$?"                                 # 期望 exit=1，列出 3 条错误
```

预期输出要点：缺 `image`、`replicas: 0 < minimum 1`、`log_level: 'verbose'` 不在枚举内。
这是**配置没过**：去修 `bad-config.json` 对应的业务配置，不要动模式状态。自动化证据：`$RUN/triage.json`、receipts `014/015-*`。

### 步骤 2 · 候选过元模式 → 进入“模式待审核”

```sh
# 第一层：JSON Schema 元模式
.venv/bin/check-jsonschema --color never --check-metaschema \
  drills/mode-release/modes/release-candidate/candidate.mode.json     # ok，exit=0
# 第二层：团队发布元模式（模式包治理元数据）
.venv/bin/check-jsonschema --color never --schemafile \
  drills/mode-release/meta/mode-bundle.meta.json \
  drills/mode-release/modes/release-candidate/candidate.mode.json     # ok，exit=0

.venv/bin/python drills/mode-release/bin/drill.py review
# 输出：候选进入待审核：reviewable_at=<UTC 时刻>
```

此时台账中候选 `status=pending_review`，`milestones.reviewable_at` 就是**“可被评审”的时刻**；`state/review-queue.json` 是待审队列。

### 步骤 3 · 评审批准（记录“批准启用”时刻）

```sh
.venv/bin/python drills/mode-release/bin/drill.py approve --reviewer zhangsan --note "元模式回执齐全，对照演练通过"
```

产物：`$RUN/approvals/release-candidate.approval.json`（审批单号、批准人、时间、模式 sha256、两道元模式回执），台账写 `milestones.approved_at`——**“批准启用”的时刻**。

### 步骤 4 · 切换启用（记录“模式已经启用”时刻）

```sh
.venv/bin/python drills/mode-release/bin/drill.py switch --mode release-candidate --actor zhangsan
cat "$(cat drills/mode-release/runs/LATEST)/state/active-pointer.json"
```

切换器先重跑两道元模式门禁、再校验批准状态，最后用临时文件 + 原子替换写指针。台账写 `milestones.activated_at` 与事件 `switch-activated`——**“模式已经启用”的时刻**。

### 步骤 5 · 实际核验实例（记录“实际核验”时刻）

```sh
.venv/bin/python drills/mode-release/bin/drill.py pipeline --project platform
```

流水线按指针用候选核验平台正式配置 `fixtures/platform-formal.config.json`，输出 `pass / PROCEED`，并写 `business-results/<BR-id>.json` 与 CLI 回执。一键流程会把该结果时间回写为候选的 `milestones.verified_at`——**“实际核验实例”的时刻**。

### 步骤 6 · 故障切换演练：失败时旧流水线继续出业务结果

```sh
.venv/bin/python drills/mode-release/bin/drill.py failover
```

该演练自动完成四个动作并写入 `failover-evidence.json`：

1. 尝试切换到损坏靶 `faulty-switch` → 元模式门禁拒绝（CLI rc=1），记录 `switch-failed`，**指针 sha 前后不变**；
2. 注入“绕过门禁落盘的坏指针”（模拟半成品切换/手工误改）；
3. 旧流水线跑 `platform`：指针预检失败 → 自动回退 `prod-baseline`（`scope=fallback-last-known-good`）→ 正式配置核验 `pass`、业务决定 `PROCEED`，业务结果照写；
4. 值班回滚指针到 `prod-baseline`。

值班含义：**切换失败不是业务中断**。发布侧有门禁拦得住就不挪指针；消费侧流水线对坏指针还有 last-known-good 回退和留证。

### 步骤 7 · 两份本地模式对照辨认（本题核心）

同一份“正常配置” `projects/order-svc/formal/order-formal.config.json`（sha256 `372b3994…2874b`），用两条命令分别核验：

```sh
# A：order-svc 显式选用的本地模式（闭集含 owner）→ 通过
.venv/bin/check-jsonschema --color never \
  --schemafile drills/mode-release/modes/local/order-standard.mode.json \
  drills/mode-release/projects/order-svc/formal/order-formal.config.json
echo "standard exit=$?"     # ok -- validation done；exit=0

# B：另一份同样合法的本地模式（闭集不含 owner）→ 拒绝
.venv/bin/check-jsonschema --color never \
  --schemafile drills/mode-release/modes/local/order-strict.mode.json \
  drills/mode-release/projects/order-svc/formal/order-formal.config.json
echo "strict exit=$?"       # ... 'owner' was unexpected；exit=1
```

也可以让编排器当场重跑并出对照报告：

```sh
.venv/bin/python drills/mode-release/bin/drill.py discriminate
# 打印：order-standard exit=0 -> pass；order-strict exit=1 -> fail
# 生成 $RUN/discrimination.md 与 discrimination.json
```

**值班辨认方法（从实际命令行结果出发）**：

- 两次运行的实例是同一文件（`discrimination.json` 里 `instance_sha256` 相同），所以结论差异只能来自 `--schemafile` 指向的模式；
- 看到 `Additional properties are not allowed ('owner' was unexpected)` + 退出码 1 的那条，其命令行 `--schemafile` 指向 `order-strict.mode.json`；规则指纹表可交叉验证：只有 `order-strict` 的属性闭集未登记 `owner`；
- 看到 `ok -- validation done` + 退出码 0 的那条指向 `order-standard.mode.json`（登记了 `owner`）；
- 每条命令的完整 argv/stdout/stderr/退出码都在 `receipts/28-*` ～ `31-*` 回执里，`transcript.log` 有完整会话记录。

### 步骤 8 · 项目显式选用的单独证据

项目声明本身是一份独立文件 `projects/order-svc/mode-declaration.json`，写明 `mode_id=order-standard` 与相对路径 `../../modes/local/order-standard.mode.json`。

演练在步骤 7 中额外让旧流水线按该声明实际执行一次 `order-svc` 项目，并汇总成 **`$RUN/project-scope-evidence.json`**，其中两份证据交叉核对：

- 声明文件 sha256 + 声明解析出的模式 sha256；
- 管线回执里实际 argv 的 `--schemafile`、实际使用模式 sha256、退出码与业务决定；
- `declaration_matches_pipeline_schema=true` 且 `declaration_mode_id_matches=true` 才认定“项目显式选用的模式真正处理了正式文件”。

这与全局指针是两条作用域：`platform` 项目走全局活跃指针，`order-svc` 走项目声明（项目作用域优先，且不做静默回退，避免污染选用证据）。

## 5. 关键时刻记录在哪里

| 时刻 | 字段/事件 | 位置 |
|---|---|---|
| 模式可被评审 | 候选 `milestones.reviewable_at` + 事件 `release-candidate-reviewable` | `state/registry.json`、`ledger.jsonl`、`state/review-queue.json` |
| 批准启用 | `milestones.approved_at` + 审批单 + 事件 `release-candidate-approved` | `approvals/release-candidate.approval.json` |
| 切换启用 | `milestones.activated_at` + 指针文件 + 事件 `switch-activated` | `state/active-pointer.json`、`state/registry.json` |
| 实际核验实例 | 候选 `milestones.verified_at` + 业务结果 + CLI 回执 + 事件 `candidate-instance-verified` | `business-results/BR-*.json`、`receipts/` |
| 切换失败/回退 | 事件 `switch-failed` / `mode-fallback` / `failover-drill-complete` | `failover-evidence.json`、`ledger.jsonl` |
| 本地对照与项目证据 | `local-modes-discriminated` / `project-scope-evidence-recorded` | `discrimination.json`、`project-scope-evidence.json` |

台账每条事件带 `seq`、`ts_utc`（毫秒 Z）、`ts_local`（本地时区），按追加顺序不可变。

## 6. 值班常用操作

```sh
# 看当前状态板（三态对照 + 模式台账 + 时刻 + 结论）
.venv/bin/python drills/mode-release/bin/drill.py board

# 只重跑辨认专题（默认作用于 runs/LATEST）
.venv/bin/python drills/mode-release/bin/drill.py identify

# 手动回滚全局指针到现役基线（门禁会重跑元模式）
.venv/bin/python drills/mode-release/bin/drill.py switch --mode prod-baseline --actor <你的工号>

# 在指定 run 目录上操作
.venv/bin/python drills/mode-release/bin/drill.py board --run-dir drills/mode-release/runs/<run-id>
```

## 7. 验收对照（需求 → 本包产物）

- “可演练的发布流程、分清三态” → 本手册第 1、4 节 + `run-drill.sh` + `board.md` / `DRILL-REPORT.md`
- “同时保留现役模式、过元模式候选、项目显式本地模式” → `modes/prod-baseline/`、`modes/release-candidate/`、`projects/order-svc/mode-declaration.json` + `modes/local/`
- “分别记录可评审/批准/实际核验时刻” → `state/registry.json` 的四个 milestone + `ledger.jsonl` + 报告第 2/6 节
- “切换失败旧流水线继续出业务结果” → `drill.py failover` + `failover-evidence.json` + `business-results/`（含 `fallback-last-known-good` 记录）
- “两份本地模式都过各自元模式、对同一正常配置结论相反” → `state/meta-gates.json`（005–008 回执全 rc=0）+ `discrimination.md`
- “从实际命令行结果辨认哪份处理正式文件” → 手册第 4 步 7 的两条原命令 + `receipts/28–31` 真实回执 + `discrimination.json`
- “项目显式选用模式有单独证据” → `projects/order-svc/mode-declaration.json` + `project-scope-evidence.json`

## 8. 说明与边界

- 本演练不修改 `check-jsonschema` 库代码；它是建在该 CLI 真实机制（`--schemafile`、`--check-metaschema`、`-o json`、退出码）之上的流程演练。
- 所有产物在本地生成，不访问网络；元模式解析使用环境内 `jsonschema`/`jsonschema-specifications` 自带的草稿元模式。
- `runs/` 是每次演练的证据输出，可随时删除后用 `run-drill.sh` 重建；模式、元模式、声明、夹具与手册是入库的流程资产。
- 生产落地时，把 `state/active-pointer.json` 替换为受评审保护的仓库指针文件（如 `release/active-pointer.json`），把 `drill.py pipeline` 的解析与回执逻辑搬进真实 CI 步骤即可，契约见 `pipeline/PIPELINE-CONTRACT.md`。
