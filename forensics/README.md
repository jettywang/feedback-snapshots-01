# 发布事故 PURL 离线核对包（FB-20261202-WORK-58252）

沿工作区 `packageurl-python` 0.17.6 的真实 `url2purl` / `purl2url` 规则，对四条核心链接（L1–L4）与两份按时间排序的 ref→提交表做离线核对。完整结论与追溯矩阵见 [`AUDIT-REPORT.md`](AUDIT-REPORT.md)。

## 复现

```sh
# 在仓库根目录
.venv/bin/python forensics/scripts/offline_check.py
# 或
python3 forensics/scripts/offline_check.py
```

脚本无网络调用，自行把仓库 `src/` 加入 `sys.path`，确保使用本工作区的转换规则。退出码 0 表示 10 项追溯断言全部通过。

## 目录

- `evidence/links.json` — 链接登记册：核心四条 `core_four=true`（L1 GitHub 标签归档、L2 GitHub 分支归档、L3 GitLab tree+目录、L4 GitHub 固定提交），补充 L5–L7。
- `evidence/observations.json` — 两次观察 OBS-1 / OBS-2 的元数据（时间、采集方式、远端、表文件）。
- `evidence/refs-observation-01-20261124.tsv` — 第一次 ref→commit 映射（2026-11-24）。
- `evidence/refs-observation-02-20261201.tsv` — 第二次 ref→commit 映射（2026-12-01，含分支移动）。
- `scripts/offline_check.py` — 转换、往返、join ref 表、断言、出报告。
- `out/conversion-results.json` — 全量转换与往返结果 + 断言（机器可读）。
- `out/traceability-checks.json` — 10 项断言及证据引用。
- `out/conclusion-traceability.json` — C1–C10 结论到链接、映射行、观察、断言与规则的追溯矩阵（机器可读）。
- `out/conversion-table.md` / `out/ref-tables.md` — 生成的 Markdown 表。
- `out/run-meta.json` — 运行环境与证据文件 SHA256。

## 一句话结论

L1 与 L2 转换出**逐字相同**的 `pkg:github/forge-relay/relay-service@release`，但 OBS-2 映射行显示标签 `release` → `9f3c1a7b…495aa`（即 L4 固定提交）而分支 `release` → `d4e7b2a9…d173`（OBS-1 时为 `7a1c9e2f…ce01`，已移动）；相同 PURL 坐标本身不能区分仓库对象，必须由带 `row_id`/`observation_id` 的 ref 表补证，唯有 L4 的完整 SHA 坐标可独立解释。
