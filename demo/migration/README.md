# Metablock → DSSE 分阶段迁移示例

本示例用本地 Ed25519 密钥和 in-toto Link 材料，演示构建平台从 Metablock
分阶段切换到 DSSE 的完整接入路径，无需任何外部服务。

## 目录内容

- `generate_fixtures.py`：生成两代本地材料、归档记录与迁移信封，并在生成时
  做一次 DUAL 模式自检。
- `run_demo.py`：依次演示历史读取、新格式验签、回退读取，以及需要人工确认
  的状态处理。
- `STATUS_GUIDE.md`：每个验证状态的逐字对照表，可直接用于解释审计结果。
- `keys/`：三个角色（`legacy-builder`、`build-platform`、`migration-role`）
  的 PEM 密钥对，仅用于本地演示。
- `materials/`：两代材料。
  - `*.legacy.link`：第一代 Metablock，保留原始签名与内容标识。
  - `*.dsse.link`：第二代新构建，直接以 DSSE 签发。
  - `*.migrated-preserved.link`：内嵌完整旧记录的迁移 DSSE。
  - `*.migrated-reference.link`：只引用归档内容标识的迁移 DSSE。
  - `*.migrated-unconfirmed.link`：归档源已变动、无法确认的迁移 DSSE。
- `archive/`：按内容标识存放的原始 Metablock 归档，供引用式迁移解析。
- `trust-store.json` / `roles.json`：验证信任库与 keyid→角色标签。

## 运行

```sh
.venv/bin/python demo/migration/generate_fixtures.py
.venv/bin/python demo/migration/run_demo.py
```

## 迁移时如何保留旧签名与内容标识

`migrate_metablock()` 不会把 Metablock 签名搬进新信封，而是：

1. 对旧 Metablock 的 canonical `signed` 计算内容标识（`sha256:<hex>`），
   与旧签名覆盖的字节完全一致；
2. 生成版本化迁移声明 `MigrationStatement`，其中 `originalSignatures`
   原样保留旧签名，`source.contentId`/`payloadId` 固定旧内容，`record`
   按 `preserve` 决定内嵌整份记录或仅留引用；
3. 用迁移角色对 DSSE PAE **独立签发**一个新信封，payloadType 为
   `application/vnd.in-toto.migration+json`；
4. 磁盘上的旧 Metablock 文件保持不变。

## 调用方如何看清格式与批准来源

```python
from in_toto.migration import load_material

view = load_material("demo/migration/materials/build-release-1.0.legacy.link")
print(view.explain())
# format=metablock content_id=sha256:... approvals=legacy-builder
```

`MaterialView` 对两代材料暴露统一字段：`envelope_format`、
`content_identifier`、`payload_type`、`approvals`（含角色标签）、
`is_migration` 以及迁移来源 `migration.source_content_id`。

## 验证入口按部署选择模式

```python
from in_toto.migration import (
    MigrationGateway, VerificationMode, directory_resolver,
)

gateway = MigrationGateway(
    VerificationMode.DUAL,
    trusted_keys=trust_store.values(),
    roles=roles,
    source_resolver=directory_resolver("demo/migration/archive"),
)
result = gateway.inspect_file(path)
print(result.status.value, result.reason)
```

迁移信封只有在 DSSE 签名有效 **且** 引用的源 Metablock 能被解析、内容标识
匹配、源签名受信、原始签名未被改动时才是 `verified`；否则得到唯一需要人工
确认的 `migration-unconfirmed`，可通过 `confirm_migration()` 记录确认留痕。
