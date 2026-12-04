# 安全配置层级迁移接入（`security_migration`）

把几项后端安全配置从迁移前的**扁平旧键**迁入新的 **`security` 子节**。各服务升级时间不同，
过渡期内同一份部署里会同时存在“只有旧键”“新旧同值双写”“新旧冲突”三类配置。

本包提供一份可直接接入的迁移读取层，满足四件事：

1. **安全读取旧键**：旧的扁平键照常解析为规范的 `security.*` 决策，未升级服务拿到正确值。
2. **确认新键**：只承认配置文件里**真正显式写出**的新子节键；值恰好等于默认值不算数。
3. **冲突回退**：新旧键显式值不一致时检测冲突，运行时按策略回退（默认采用旧键值），
   并把冲突交给发布门禁，不允许未和解的冲突进入新发布。
4. **批准源保持**：批准台账把批准绑定到“规范键 + 批准时登记的来源键 + 值指纹”；
   回退到旧键时，同一批准沿键族血缘继续有效。默认值不经历审批，拥有独立状态，
   并继续保留正常程序此前的配置模式。

核心库只依赖 Ruby 标准库（`yaml`/`json`/`digest`/`set`），不依赖 dry-configurable
内部契约；与 `dry-configurable` 的衔接只走公开 DSL 与 `Config#update`/读取 API
（见 `lib/security_migration/dry_configurable_bridge.rb`）。

## 目录

```
security_migration/
├── README.md
├── verify.sh                         # 一键复现：演示断言 + RSpec
├── DEMO_OUTPUT.txt                   # 最近一次完整演示的真实输出（30 项断言全过）
├── lib/security_migration/
│   ├── mapping.rb                   # KeyMapping：新规范路径 / 旧键 / 旧程序默认值
│   ├── document.rb                   # 带“显式存在性”追踪的 YAML/JSON 加载器
│   ├── source.rb                    # Source 来源候选 + Origin/ApprovalState
│   ├── fingerprint.rb                # 值指纹（批准绑定精确值）
│   ├── approval_ledger.rb           # 批准记录/链接/台账（精确匹配 + 键族继承）
│   ├── conflict.rb                  # Conflict 与 ConflictError
│   ├── decision.rb                   # 单项决策结果
│   ├── resolution.rb                 # 整份配置的聚合结果、嵌套/扁平哈希、发布门禁
│   ├── resolver.rb                   # 接入主流程：读旧键→确认新键→冲突回退→挂批准
│   └── dry_configurable_bridge.rb    # 写入真实 Dry::Configurable security 子节
├── examples/
│   ├── run_demo.rb                  # 三份配置 + 反例对照 + 回退演练（自带断言）
│   ├── configs/
│   │   ├── 01_legacy_only.yml       # 验收配置一：只有旧键
│   │   ├── 02_dual_write.yml        # 验收配置二：新旧同值双写
│   │   ├── 03_conflict.yml           # 验收配置三：新旧冲突（两侧各自获批）
│   │   └── 04_rollback.yml          # 回退演练配置：撤回新子节、旧键承载已批准新值
│   └── approvals/
│       └── security-approvals.json   # 批准台账（旧治理 4 条 + 新评审 5 条 + 废止 1 条）
└── spec/                             # 44 个 RSpec 示例
```

迁移覆盖的四项安全配置（`lib/security_migration/mapping.rb`）：

| 规范新键（新子节） | 旧扁平键 | 旧程序默认值（继续保留的模式） |
| --- | --- | --- |
| `security.tls.min_version` | `tls_min_version` | `"TLSv1.2"` |
| `security.tls.ciphers` | `tls_ciphers` | 三个 `ECDHE-*` TLS1.2 套件 |
| `security.hsts.enabled` | `hsts_enabled` | `false` |
| `security.session.timeout_seconds` | `session_timeout_seconds` | `1800` |

## 运行与验证

```sh
# 1) 零依赖演示：三份配置真实读取 + 反例对照 + 回退批准保持（26 项内置断言）
ruby security_migration/examples/run_demo.rb

# 2) 含 dry-configurable 桥接的完整演示（30 项断言，输出见 DEMO_OUTPUT.txt）
.feedback/bundle-env exec ruby -Ilib -Isecurity_migration/lib \
  security_migration/examples/run_demo.rb

# 3) 接入层测试（44 examples）
.feedback/bundle-env exec rspec --options /dev/null \
  -Isecurity_migration/lib -Ilib security_migration/spec

# 或一键全部执行
bash security_migration/verify.sh
```

仓库原有测试未受影响：文档基线命令 36 examples、全量 `spec/` 123 examples 均 0 failures。

## 读取语义

每个 `KeyMapping` 产生若干 `Source` 候选，每个候选都带 `origin`、实际写出的 `key`、
`value`、来源文件和 `explicit` 标志：

- `new_key`：新子节键在文件中**显式存在**（`explicit=true`）。
- `legacy_key`：旧扁平键在文件中**显式存在**（`explicit=true`）。
- `default`：来自映射默认值（`explicit=false`）。默认值是旧程序此前的配置模式，
  只在没有任何显式值时生效，且不进入批准匹配。

迁移状态：

| 状态 | 含义 | 采用来源 |
| --- | --- | --- |
| `default_only` | 新旧键都没写 | 默认值（`approval_state=default_unapproved`） |
| `legacy_only` | 只有旧键显式写出 | 旧键 |
| `new_only` | 只有新键显式写出 | 新键 |
| `dual_write_consistent` | 新旧键都显式写出且值深相等 | 新键（两处来源都保留） |
| `conflict_fallback_legacy` | 新旧都显式但值不同，策略 `:legacy`（默认） | 旧键，记录回退 |
| `conflict_fallback_new` / 自定义 / `:raise` | 其他冲突策略 | 新键 / 调用方选择 / 抛 `ConflictError` |

批准状态：`approved`（显式值命中来源绑定的批准）、`unapproved`（显式但无批准）、
`default_unapproved`（默认值，独立状态）。

### 批准为什么不能“按值”匹配

难度反例：**两键同值可能只是其中一处用了默认值**。若先把缺失的新键用默认值补齐再按值
比较，`01_legacy_only.yml` 里 `tls_min_version: "TLSv1.2"`（显式旧键）会和
`security.tls.min_version` 的默认值 `"TLSv1.2"`“相等”，被误判成双写完成，
进而按裸值把默认来源当成已登记、已批准。

本接入层的防线：

- `Document` 维护**真实写出键的存在集合**，解析器从不把默认值混入显式来源；
- “确认新键”只看新路径是否在存在集合中（`Decision#new_key_present?`），与值是否相等无关；
- 批准台账记录 `canonical_key + registered_key + value_fingerprint` 三元组，
  `ApprovalLedger#approval_for` 只对**显式来源**调用，且要求登记键属于该映射的键族；
- 演示脚本内置了一个朴素按值合并器作为对照（`naive_value_only_view`），
  在 `01` 的 TLS 项上真实复现误判，而接入层结论是 `legacy_only`、新键未显式写出。

## 三份配置的真实读取结果

以下结果均由 `examples/run_demo.rb` 对仓库内三份 YAML 实跑得出（完整逐候选输出见
`DEMO_OUTPUT.txt`，断言见脚本末尾与 `spec/resolver_scenarios_spec.rb`）。

### 配置一 `examples/configs/01_legacy_only.yml` —— 旧键

文件只写四个旧扁平键，无 `security:` 子节。四项全部 `legacy_only`，生效值取自旧键，
并精确命中旧治理批准：

| 规范键 | 真实生效值 | 采用来源 | 批准 |
| --- | --- | --- | --- |
| `security.tls.min_version` | `"TLSv1.2"` | `tls_min_version`（旧键，显式） | `APR-OLD-TLS-001` |
| `security.tls.ciphers` | 三个 `ECDHE-*` 套件 | `tls_ciphers`（旧键，显式） | `APR-OLD-CIPHER-001` |
| `security.hsts.enabled` | `true` | `hsts_enabled`（旧键，显式） | `APR-OLD-HSTS-001` |
| `security.session.timeout_seconds` | `1200` | `session_timeout_seconds`（旧键，显式） | `APR-OLD-SESS-001` |

注意 TLS 项的旧键值 `"TLSv1.2"` 与新键默认值相同，但新键并未写出：
候选列表里默认候选 `explicit=false`、批准为 `-`；门禁放行（无冲突）。

### 配置二 `examples/configs/02_dual_write.yml` —— 同值双写

旧键与 `security:` 子节都显式写出，四项两处值完全一致，全部 `dual_write_consistent`，
采用新键来源并直接命中新评审批准：

| 规范键 | 两处同值 | 采用来源 | 新键批准（旧键重复来源的关联批准） |
| --- | --- | --- | --- |
| `security.tls.min_version` | `"TLSv1.3"` | `security.tls.min_version` | `APR-NEW-TLS-002`（旧键侧经键族继承同 ID） |
| `security.tls.ciphers` | 两个 `TLS_*_SHA384/256` 套件 | `security.tls.ciphers` | `APR-NEW-CIPHER-002` |
| `security.hsts.enabled` | `true` | `security.hsts.enabled` | `APR-NEW-HSTS-002`（旧键侧精确命中 `APR-OLD-HSTS-001`） |
| `security.session.timeout_seconds` | `900` | `security.session.timeout_seconds` | `APR-NEW-SESS-002` |

### 配置三 `examples/configs/03_conflict.yml` —— 冲突（两侧各自获批）

四项新旧值都不一致，且两侧的显式值在台账里各有批准（TLS/套件/超时是旧基线 vs 新加固；
HSTS 是旧键 `true` 的 `APR-OLD-HSTS-001` 对新键 `false` 的例外批准 `APR-NEW-HSTS-003`）。
默认 `:legacy` 策略下四项全部 `conflict_fallback_legacy`：

| 规范键 | 新键值 / 新批准 | 旧键值 / 旧批准 | 运行时生效（回退） |
| --- | --- | --- | --- |
| `security.tls.min_version` | `"TLSv1.3"` / `APR-NEW-TLS-002` | `"TLSv1.2"` / `APR-OLD-TLS-001` | `"TLSv1.2"` |
| `security.tls.ciphers` | 两个 TLS1.3 套件 / `APR-NEW-CIPHER-002` | 三个 ECDHE 套件 / `APR-OLD-CIPHER-001` | 三个 ECDHE 套件 |
| `security.hsts.enabled` | `false` / `APR-NEW-HSTS-003` | `true` / `APR-OLD-HSTS-001` | `true` |
| `security.session.timeout_seconds` | `900` / `APR-NEW-SESS-002` | `1200` / `APR-OLD-SESS-001` | `1200` |

真实读取结果：旧服务继续拿到旧侧有效值；`Resolution#new_release_ready?` 为 `false`，
`release_blockers` 给出 4 条带两侧批准 ID 的阻断——冲突不会静默带入新发布。
需要更严格时可用 `conflict_policy: :raise`（抛 `SecurityMigration::ConflictError`，
错误对象携带完整 `Conflict`）或自定义 callable 策略。

## 回退时批准如何保持

回退配置 `examples/configs/04_rollback.yml` 撤回整个 `security:` 子节，只保留旧键，
但旧键写入的是此前在新键上获批的加固值（与 `02` 的新键值相同）。**批准台账不变**，
用同一个 `Resolver` 先后解析 `02` 与 `04`，真实对照（摘自 `DEMO_OUTPUT.txt`）：

```
security.tls.min_version | security.tls.min_version -> APR-NEW-TLS-002 | tls_min_version -> APR-NEW-TLS-002（继承自 security.tls.min_version）
security.tls.ciphers     | security.tls.ciphers     -> APR-NEW-CIPHER-002 | tls_ciphers     -> APR-NEW-CIPHER-002（继承自 security.tls.ciphers）
security.hsts.enabled    | security.hsts.enabled    -> APR-NEW-HSTS-002 | hsts_enabled    -> APR-OLD-HSTS-001（旧键直接登记）
security.session.timeout_seconds | ... -> APR-NEW-SESS-002 | session_timeout_seconds -> APR-NEW-SESS-002（继承自 ...）

关键保持证据（TLS 最低版本）:
  02: 读取来源 security.tls.min_version，批准 APR-NEW-TLS-002（登记来源 security.tls.min_version）
  04: 读取来源 tls_min_version，批准 APR-NEW-TLS-002，carried=true，原登记来源=security.tls.min_version
  => 回退后旧键 tls_min_version=TLSv1.3 仍由同一批准 APR-NEW-TLS-002 覆盖，批准源未丢失。
```

保持机制：批准以稳定的 `canonical_key` 为锚，记录批准时的 `registered_key` 与值指纹；
解析回退配置时，选中的显式旧来源与台账记录满足“同 canonical + 同值指纹 +
登记键属于同一键族（规范路径或声明的旧键别名）”。当前读取键与登记键不同则返回
`ApprovalLink(carried: true, carried_from: <原登记键>)`，**批准 ID 不变、批准人/时间/
范围可审计**。若旧键本身存在精确登记的批准（如 HSTS 的 `APR-OLD-HSTS-001`），
精确匹配优先于继承匹配。已废止（`status: revoked`，如 `APR-REVOKED-TLS-000` 的
`TLSv1.0`）不会被重新采纳。

## 接入 dry-configurable

```ruby
require "security_migration"
require "security_migration/dry_configurable_bridge"

ledger = SecurityMigration::ApprovalLedger.load(
  "security_migration/examples/approvals/security-approvals.json"
)
resolution = SecurityMigration::Resolver.new(
  ledger: ledger,                 # 可选；默认空台账（显式值将标 unapproved）
  conflict_policy: :legacy        # 也可 :new / :raise / callable
).resolve_file("path/to/service-security.yml")

# 决策与来源/批准（审计、日志、门禁）
decision = resolution["security.tls.min_version"]
decision.effective_value          # => "TLSv1.2"（03 冲突回退时）
decision.selected_source.origin   # => :legacy_key
decision.approval.approval_id     # => "APR-OLD-TLS-001"

# 喂给真实的新子节配置（宿主按 Registry 默认值声明 security 嵌套设置）
host = SecurityMigration::DryConfigurableBridge.build_and_apply(resolution)
host.config.security.tls.min_version        # => 回退后的安全有效值
host.config.security.tls.configured?(:min_version) # => true（经 update 显式赋值）

# 面向尚未升级的旧程序：
resolution.legacy_hash   # => { "tls_min_version" => ..., "hsts_enabled" => ... }
# 面向新子节读者：
resolution.nested_hash   # => { "security" => { "tls" => { "min_version" => ... } } }
# 发布门禁：
resolution.new_release_ready?   # 冲突时 false
resolution.release_blockers     # 每条冲突的两侧值与批准 ID
```

桥接演示在 bundle 环境下的真实读取（`DEMO_OUTPUT.txt` 第 177–183 行）：
`03_conflict` 经桥接写入 `config.security.tls.min_version` 的是回退值 `"TLSv1.2"`，
而不是新键冲突值 `"TLSv1.3"`；全新宿主的默认读取为 `"TLSv1.2"` 且
`configured?(:min_version) == false`，与“显式设置过的值和来源”的判断一致。

## 扩展新安全项

在 `lib/security_migration/mapping.rb` 的 `Registry.build` 中增加一个 `KeyMapping`
（`canonical` 新路径、`legacy` 旧键数组、`default` 旧程序默认值、中文标签），
在 `dry_configurable_bridge.rb` 的宿主声明中补同名嵌套 setting，并在示例配置/台账/
规格中补充对应条目即可；解析、冲突、批准、门禁与演示断言会自动覆盖。
