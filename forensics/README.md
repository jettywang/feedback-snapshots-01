# 编码证据与原字节位置取证（FB-20261208-WORK-58613）

本目录是“两家供方表面数据一致、复盘回到原字节”任务的可复现交付包。完整叙述与数值见
[`REPORT.md`](./REPORT.md)。

## 目录

- `REPORT.md` — 取证报告：实际编码与依据、统一字节坐标、双重复核、片段回读、向前读示例、缺证清单。
- `archives/` — 两份确定性生成的供方档案与 `MANIFEST.json`（逻辑表、编码、BOM、sha256）。
  - `supplier_a_utf8_bom.csv` — UTF-8 + BOM（`EF BB BF`），含中文多字节字段，236 字节。
  - `supplier_b_gb18030.csv` — GB18030 无 BOM，同一逻辑表，194 字节。
- `tools/build_archives.rb` — 从同一张逻辑表确定性重建两份档案。
- `tools/verify_evidence.rb` — 主复核：显式编码 + 默认自动读取 + 向前读，115 项断言，产出 JSON。
- `tools/forward_only_example.rb` — 只能向前读的坐标验证示例（含真实 `IO.pipe` 的 `ESPIPE`）。
- `evidence/` — 运行产物：
  - `verification_report.json` / `verification_output.txt`
  - `forward_only_report.json` / `forward_only_output.txt`
  - `rspec_focused_output.txt`（951 例聚焦测试日志）

## 一键复现

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec ruby forensics/tools/build_archives.rb
.feedback/bundle-env exec ruby forensics/tools/verify_evidence.rb
.feedback/bundle-env exec ruby forensics/tools/forward_only_example.rb
.feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null -r ./spec/spec_helper \
  spec/smarter_csv/encoding_evidence_spec.rb
```

库能力文档见 [`../docs/encoding_evidence.md`](../docs/encoding_evidence.md)；实现见
[`../lib/smarter_csv/encoding_evidence.rb`](../lib/smarter_csv/encoding_evidence.rb)。
