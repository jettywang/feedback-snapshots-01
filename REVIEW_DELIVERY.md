# 样式发布复核 · 交付说明（FB-20261208-WORK-58633）

任务：发布后台解析站点样式中的团队共享资料导入，审核结果要能明确区分
「只看过名字的导入」与「已用本地批准资料复核的导入」；用两个本地样式目录放置
同名共享资料，限定每份主样式可引用的记录；解析保留原始规则位置，以本地清单确认
实际内容，缺材料只保留预览线索；其中一份资料改为获准发布的新版本，另一份仍只记录
声明；交付实际解析、依赖绑定与复核回执，发布人可查到每次确认了哪份本地材料。

实现为仓库内自包含 Python 包 `release_review/`（基于仓库自带 tinycss2 1.5.1，
不修改 tinycss2 库代码），场景夹具在 `scenario/`，实际运行产物在 `out/`，
可复现证据在 `evidence/`，回归测试在 `tests/test_release_review.py`。

## 一键验证

```sh
# 1) 重建场景并跑完整管线（解析 → 绑定 → 回执 → 报告 → 查询 → 签名校验）
./scripts/run_publish_review.sh

# 2) 状态转换剧情：两份同名资料最初都是声明 → 仅 catalog-alpha 升级为获准 2.1.0
./scripts/demo_transition.sh        # 记录见 evidence/transition.txt

# 3) 发布人查询演示（按记录/主样式/判定/回执号）
./scripts/demo_query.sh            # 记录见 evidence/query-lookups.txt

# 4) 自动化不变量测试
.venv/bin/python -m pytest tests/test_release_review.py -q -o addopts=
.venv/bin/python -m pytest -q -o addopts= tests/test_tinycss2.py   # 上游基线
```

## 需求 → 实现 → 证据

| 题面要求 | 实现位置 | 运行证据 |
|---|---|---|
| 发布后台解析站点样式 | `release_review/css_imports.py`（tinycss2 `parse_stylesheet` + 字节编码解码，支持顶层/嵌套/`url()` 形态）；管线发现 `scenario/site_styles/**/*.css` | `out/parse-report.json`；`evidence/run-demo.txt` |
| 两个本地样式目录放同名共享资料 | `scenario/materials/catalog-alpha/tokens.css` 与 `scenario/materials/catalog-beta/tokens.css`（同名不同内容、不同哈希） | `scenario/registry/materials-manifest.json` 的 `same_name_guard` 与同名记录组；`out/summary.json` 的 `same_name_manifest_groups` |
| 限定每份主样式可以引用哪份记录 | 清单 `bindings`：`(主样式, import_spec) → record_id` 精确索引，`release_review/manifest.py`；解析出的名字只用于查绑定，不做文件名全局匹配 | `out/binding-report.json`；报告 `out/review-report.md` 第 2 节 |
| 解析出的导入保留本来的规则位置 | 每条导入记录 1 基 `line/column`（指向 `@`）、URL token 位置、AST `rule_path`（如 `rules[1]`、`rules[1].content[1]`）、`parent_chain`、原始规则切片 `rule_text` | `out/parse-report.json`；回执 `import` 段；测试 `test_extract_imports_keeps_positions_and_nested_paths`、`test_committed_scene_positions_point_at_real_at_sign` |
| 以本地清单确认被引用的实际内容 | `release_review/binder.py` 读取绑定记录的 `local_path` 实际字节，计算 sha256/大小并与清单登记值比对 | 每份回执 `material_check`（`actual_sha256` vs `manifest_sha256`、`sha_match`）；篡改测试 `test_hash_drift_is_rejected_not_path_bound` |
| 缺材料时只保留预览线索 | `missing_material` / `unbound_import` / `binding_target_mismatch` 只写 `preview_clues`（位置、原文、登记声明、声明预览），`confirmed_material=null`，不伪造内容指纹 | `out/review-report.md` 第 5 节；回执 `RCP-20261208010017-3621c27e`（widget-kit 缺件） |
| 一份资料改成获准发布的新版本 | `scenario.py --state approved` 生成 catalog-alpha `tokens.css` 2.1.0 + `APPROVAL-RECORD.json` + 清单 `approved_release` 与新哈希；`--state declared` 为旧声明稿 | `evidence/transition.txt` 阶段 A/B；测试 `test_promote_alpha_to_approved_new_version_leaves_beta_declared` |
| 另一份仍只记录了声明 | catalog-beta `tokens.css` 1.0.0-declared + `DECLARATION-RECORD.json`，清单状态 `declaration_only`；哈希一致也不复核 | 回执 `RCP-20261208010017-e6a3e1b2`（campaign.css:7:1，`declared_only`） |
| 交实际解析、依赖绑定和复核回执 | 一次 `run` 同时产出 `out/parse-report.json`、`out/binding-report.json`、`out/review-report.md`、`out/receipts/*.json`、`out/ledger/receipts.jsonl` | `out/runs/RUN-20261208010017-df8d60/` 为本次运行快照 |
| 发布人能查到每次确认了哪份本地材料 | `python -m release_review query [--record|--main|--verdict|--receipt|--json]`；台账 append-only；回执含 `confirmed_material`（记录 ID/路径/版本/哈希/批准人）与 HMAC 签名 | `evidence/query-lookups.txt`；`query --receipt RCP-20261208010017-d3a2ab99` |

## 关键反例（安全机制）

`home.css:9:1` 与 `campaign.css:7:1` 的导入文本逐字相同（`@import "tokens.css";`），
两个目录又有同名 `tokens.css`。系统不按字符串路径/文件名解析：

- home 经 `BND-HOME-ALPHA-TOKENS` 绑定 `MAT-TOKENS-ALPHA` → 实际读取
  `scenario/materials/catalog-alpha/tokens.css`（2.1.0，sha256
  `3d4e1f3fbb04bc35617b4e8d0830521bd29e74309b3ab17e4b8cc5382560806f`），
  哈希与批准清单一致 → `verified_approved`，回执 `RCP-20261208010017-d3a2ab99`。
- campaign 经 `BND-CAMPAIGN-BETA-TOKENS` 绑定 `MAT-TOKENS-BETA` → 只能核对
  `scenario/materials/catalog-beta/tokens.css`（1.0.0-declared，sha256
  `eca02e6c50c6d82fa69ab599a89bd82dcaea45d0d66d49d2e22488a8938bb469`），
  状态仅声明 → `declared_only`，`confirmed_material=null`；该回执 JSON 不含
  alpha 的记录 ID、哈希或路径（测试断言）。

即：**改一个同名文件的获准版本，不会让另一目录的同名依赖被报告为已复核。**

## 产物清单

- `release_review/`：工具包（解析、清单、绑定、回执、报告、CLI、场景工厂），详见 `release_review/README.md`。
- `scenario/`：场景夹具（4 个主样式、2 个材料目录、3 份清单记录、3 条绑定、2 份登记/批准旁证）。
- `out/`：本次实际运行产物——`review-report.md`、`parse-report.json`、`binding-report.json`、
  `summary.json`、`runs/<run_id>/` 运行快照、`receipts/` 5 份回执、`ledger/receipts.jsonl` 台账与签名密钥。
- `evidence/`：`run-demo.txt`（一键脚本完整输出）、`transition.txt`（声明→批准转换）、
  `query-lookups.txt`（发布人查询与签名校验）。
- `tests/test_release_review.py`：10 个不变量测试（全部通过）；上游 `tests/test_tinycss2.py`
  17120 项基线全部通过，tinycss2 源码未改动。

## 备注

- 工具只依赖标准库与仓库已安装的 tinycss2；无需网络或外部服务。
- 回执 HMAC 密钥是本地自检密钥（`out/ledger/signing-key.json`，权限 600），用于台账
  篡改自检（`verify-ledger`），不构成跨系统身份认证。
- 重新运行 `./scripts/run_publish_review.sh` 会以 `--fresh` 重建 `out/`；
  不加 `--fresh` 的 `run` 会向台账追加新的确认记录，便于追溯每次复核。
