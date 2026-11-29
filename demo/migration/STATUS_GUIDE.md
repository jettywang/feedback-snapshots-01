# 验证状态对照（Verification Status Guide）

迁移门面（`in_toto.migration`）把每次验证结果统一成
`VerificationStatus`，调用方不需要解析异常即可判断每份材料能否被自动
接受、为什么、由谁批准。下表可直接用于向运维或审计解释每个状态。

## 部署模式 `VerificationMode`

| 模式 | 接受的格式 | 用途 |
|---|---|---|
| `legacy-only` | 仅 Metablock | 迁移开始前的现状；任何 DSSE 材料都被拒绝 |
| `dual` | Metablock + DSSE | 逐步切换的共存期，归档系统两代都能读 |
| `dsse-only` | 仅 DSSE | 迁移完成后的目标态；Metablock 只能走回退读取 |

模式只决定“格式门控”，签名信任与迁移引用确认在门控通过后独立执行。

## 状态 `VerificationStatus`

| 状态 | 含义 | 触发条件 | `accepted` | `requires_confirmation` | 调用方应做什么 |
|---|---|---|---|---|---|
| `verified` | 材料可自动接受 | 格式被当前模式允许；信任库中的密钥对该格式的签名输入验签通过；迁移信封还需确认其引用的源 Metablock | 是 | 否 | 正常入库/放行 |
| `migration-unconfirmed` | **唯一需要人工确认的状态** | DSSE 签名本身有效且格式允许，但迁移声明引用的原始 Metablock 无法确认：归档中找不到、内容标识不一致、源签名不受信，或原始签名被改动 | 否 | 是 | 不得自动批准；走人工复核，用 `confirm_migration()` 留痕 |
| `format-not-allowed` | 材料格式被部署模式禁用 | 例如 `legacy-only` 下收到 DSSE，或 `dsse-only` 下收到 Metablock | 否 | 否 | 按部署策略拒绝；历史场景改用 `read_or_fallback()` |
| `untrusted-signer` | 没有任何签名来自信任库密钥 | 材料上的 keyid 均不在配置的信任库中 | 否 | 否 | 拒绝并核对密钥配置/签发来源 |
| `signature-invalid` | 存在匹配的受信密钥，但签名验不过 | keyid 命中信任库，但对规范签名输入（Metablock 为 canonical JSON，DSSE 为 PAE）验签失败，典型为内容被篡改或密钥不匹配 | 否 | 否 | 拒绝并按疑似篡改处理 |
| `malformed` | 字节无法解析为任一受支持格式 | JSON 损坏、缺少 `signed`/`payload` 字段，或迁移声明缺少必填字段/版本不支持 | 否 | 否 | 拒绝并保留原件用于排查 |

## 三条读取路径与状态对应

| 路径 | 入口 | 示例材料 | 典型结果 |
|---|---|---|---|
| 历史读取 | `gateway.read(legacy)`（`dual`/`legacy-only`） | `build-release-1.0.legacy.link` | `verified`，批准来源为 `legacy-builder` |
| 新格式验签 | `gateway.read(new_dsse)`（`dsse-only`） | `build-release-2.0.dsse.link`、`*.migrated-*.link` | 新构建为 `verified`；迁移信封在引用确认后为 `verified`，否则 `migration-unconfirmed` |
| 回退读取 | `gateway.read_or_fallback(legacy)`（`dsse-only`） | 历史 Metablock | 主策略给 `format-not-allowed`，回退到 `dual` 策略后 `verified`，结果带 `fallback_used=True` 与 `primary_status` |

回退不会悄悄提升被拒材料：只有当历史策略给出不同且可接受的结论时才标记
`fallback_used`；若历史策略同样拒绝（例如迁移无法确认），则原样返回主策略
结果，不带回退标记。

## 批准来源（Approval Source）

`MaterialView.approvals` 列出材料上的每个签名及对应角色：

- Metablock：对 `signed` 的 canonical JSON 签名，角色来自信任库 `roles` 映射；
- 普通 DSSE：对 DSSE PAE 的独立签名；
- 迁移 DSSE：由迁移角色独立签发；被迁移的旧签名不用于验签，而是原样保存在
  迁移声明的 `originalSignatures` 中，仅作来源凭证。

`VerificationResult.approving_keyids` 只包含实际验签通过的 keyid，可与
`approvals`（材料上声称的全部签名）区分信任与否。
