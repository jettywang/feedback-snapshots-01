# 恶意响应端到端差分回放

- 生成时间(UTC): 2026-12-04T16:31:07Z
- 路径: 真实 `xmlrpc.client.ServerProxy` 入口 → 真实 HTTP 分帧(socketpair) → 恶意 XML-RPC 响应体

| 载荷 | 初始化 | 观测结果 | 解析器 | 预期 | 判定 |
|---|---|---|---|---|---|
| `entity` | `baseline` | 'PWNED-58428' | `xmlrpc.client.ExpatParser` | 未补丁 expat 展开内部实体，返回 `PWNED-58428` | ✅ PASS |
| `entity` | `wrap-only` | 'PWNED-58428' | `xmlrpc.client.ExpatParser` | 只装 gzip 包装层；普通响应不经过包装，解析器仍为 stdlib，实体被展开 | ✅ PASS |
| `entity` | `both` | defusedxml.common.EntitiesForbidden: EntitiesForbidden(name='evil', system_id=None, public_id=None) | `defusedxml.xmlrpc.DefusedExpatParser` | DefusedExpatParser 在实体声明处抛 `EntitiesForbidden` | ✅ PASS |
| `entity` | `parser-only` | defusedxml.common.EntitiesForbidden: EntitiesForbidden(name='evil', system_id=None, public_id=None) | `defusedxml.xmlrpc.DefusedExpatParser` | 仅选 DefusedExpatParser 同样抛 `EntitiesForbidden` | ✅ PASS |
| `bomb` | `both` | defusedxml.common.EntitiesForbidden: EntitiesForbidden(name='a', system_id=None, public_id=None) | `defusedxml.xmlrpc.DefusedExpatParser` | billion-laughs 夹具在首个实体声明处即被拒 | ✅ PASS |

结论: 正常短响应在四种初始化下结果完全一致（见 REPLAY_REPORT.md）；同一真实入口面对实体攻击响应时，补丁层按设计拒绝，未补丁入口则会展开实体。
