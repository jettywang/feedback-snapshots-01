# 取证复核页选择示例（pdfplumber provenance kit）

一次取证复核会从两份独立 PDF 中挑选若干页，调查单（清单）里有时会**重复引用同一页**。
本示例在 pdfplumber 之上实现了一套可回溯、可对证、可续跑的页选择流程：

- 每条 pdfplumber 提取结果都带得回**原档路径、原档 SHA-256、PDF 实际页号**；
- 查看与机器记录都**严格按调查员提交清单的顺序**，重复引用逐条保留；
- 身份分两层：`page_uid = sha256(source_id, 实际页号)` 标识原档中的物理页（重复引用、跨次重跑保持稳定）；
  `record_id = sha256(review_id, item_id, source_id, page)` 标识“该次选择”中的清单条目；
- 正文 `extraction.text` 就是 `page.extract_text()` 的原样返回，普通提取用法完全兼容；
- 找不到的页/档写成失败事项（`failures.jsonl` + 记录 `status="failed"` + 预览红框小节），不中断整批；
- 确认台账按稳定 `record_id` 持久化；缺页恢复后重跑，先前确认自动挂回并重新哈希对证，不会被覆盖。

## 目录

```
examples/forensic_review/
├── reviewkit/                 # 可复用的小包（仅依赖 pdfplumber + 标准库）
│   ├── identity.py           # 稳定 ID / SHA-256 / 时间戳
│   ├── checklist.py           # 调查员清单加载与校验（顺序即查看顺序）
│   ├── fixtures.py             # 无第三方依赖的最小 PDF 写入器 + 两份示例小档内容
│   ├── reader.py               # pdfplumber 读取、溯源、失败事项、回原档核验
│   ├── ledger.py              # 确认台账（JSON 快照 + JSONL 追加事件，原子落盘）
│   ├── report.py               # preview.md 预览与 comparison.md 对照表
│   ├── runner.py              # 串联整次复核并写出全部产物
│   └── cli.py                  # `run` / `confirm` 命令行
├── demo.py                    # 端到端故事 + 23 项内置自检（含恢复与留存断言）
├── demo_console.txt           # 最近一次 demo 的完整控制台记录（含对照表输出）
├── work/                      # demo 生成的夹具：两份 PDF、初版 2 页 beta 备份、清单
└── output/                    # demo 产物（预览/机器记录/失败事项/台账/两阶段留档）
    ├── preview.md             # 最终预览（恢复 + 5 条确认后，按清单顺序）
    ├── comparison.md          # 预览小节 ↔ 机器记录字段的逐行对照
    ├── records.jsonl          # 机器记录：9 行，与清单 seq 一一对应
    ├── page_objects.jsonl     # 去重后的稳定页对象（6 个物理页，含 citations 链）
    ├── failures.jsonl         # 终版仍未找到的事项（SEL-009 源档缺失）
    ├── run_summary.json       # 统计与顺序索引
    ├── verification_report.json  # 每条成功记录回原档重验结果
    ├── confirmations.json     # 确认台账快照（5 条，跨两个时间点）
    ├── confirmations.events.jsonl  # 确认事件追加日志
    ├── demo_checks.json       # demo 全部自检结果
    ├── run1_initial/          # 初次运行留档：SEL-006 越界 + SEL-009 缺档
    └── run2_recovered/        # 补页恢复后重跑留档：旧确认自动挂载
```

自动化测试在仓库根的 `tests/test_forensic_review.py`（7 个用例，含恢复后确认留存与 demo 全流程）。

## 运行

在仓库根目录（本仓库自带 `.venv`，pdfplumber 为可编辑安装）：

```sh
# 1) 跑完整示例：生成 work/ 夹具与 output/ 全套对照产物，并执行内置自检
.venv/bin/python examples/forensic_review/demo.py

# 2) 跑测试（本环境未装 pytest-cov，而 setup.cfg 的 addopts 带 --cov，需先清空 addopts）
.venv/bin/python -m pytest tests/test_forensic_review.py -q -o addopts=

# 3) 命令行用法
cd examples/forensic_review
../../.venv/bin/python -m reviewkit.cli run \
  --checklist work/checklist.json \
  --out output/manual-run \
  --ledger output/confirmations.json --compare
../../.venv/bin/python -m reviewkit.cli confirm \
  --records output/manual-run/records.jsonl --seq 1 \
  --ledger output/confirmations.json \
  --reviewer "复核员·周砚" --note "与原档一致"
```

> 若用系统 Python，只要已安装 `pdfplumber` 即可（本任务环境的系统 `python3` 也可直接导入仓库内 pdfplumber）。

## 示例清单长什么样

`work/checklist.json`（由 `reviewkit.fixtures.write_example_checklist` 生成）是一份有序 JSON：

```json
{
  "review_id": "FR-20261202-01",
  "title": "取证复核会示例清单（两份独立小档）",
  "investigator": "调查员 周砚",
  "submitted_at": "2026-12-02T09:00:00+08:00",
  "docs_root": "docs",
  "selections": [
    {"item_id": "SEL-001", "source_id": "EVID-ALPHA", "file": "evidence_alpha.pdf", "page": 1,
     "reason": "A-1 证人陈述首页", "tags": ["陈述"]},
    {"item_id": "SEL-004", "source_id": "EVID-ALPHA", "file": "evidence_alpha.pdf", "page": 1,
     "reason": "重复引用 A-1 同一页"}
  ]
}
```

- `item_id` 必须在清单内稳定且唯一；缺省按 `SEL-001…` 生成。重跑同一清单时 `record_id` 才可复现，确认台账才能续接。
- `page` 是 PDF 内**从 1 开始的实际页号**（对应 pdfplumber `Page.page_number`）。
- `docs_root` 相对清单文件所在目录解析；`file` 也可给绝对路径。

## 身份与对证模型

| 层级 | 字段 | 构成 | 稳定性 | 用途 |
| --- | --- | --- | --- | --- |
| 原档 | `identity.source_id` + `provenance.source_path` + `source_sha256` | 调查员案卷编号 + 解析路径 + 读取时整档字节指纹 | `source_id` 稳定；整档 SHA 在换版/补页后会变 | 查回原文件、完整性 |
| 物理页对象 | `identity.page_uid` | `sha256(source_id, 实际页号)` 前 16 位 | 跨重复引用、跨重跑稳定 | 重复条目共享同一读取对象与 `content_sha256`，稳定对证 |
| 清单选择记录 | `identity.record_id` | `sha256(review_id, item_id, source_id, page)` | 同一复核批次+清单条目跨运行稳定；换一次选择则不同 | 预览小节、JSONL 行、确认台账的键 |

机器记录（`records.jsonl` 每行一条，按 seq 排序）的关键结构：

```json
{
  "schema": "forensic-review/record/v1",
  "status": "ok",
  "seq": 4,
  "selection": {"item_id": "SEL-004", "source_id": "EVID-ALPHA", "file": "evidence_alpha.pdf", "page": 1},
  "identity": {
    "record_id": "rec_ebd669711ba5bebc",
    "page_uid": "pg_ae4e77b0b0936dfd",
    "review_id": "FR-20261202-01", "item_id": "SEL-004",
    "source_id": "EVID-ALPHA",
    "source_sha256": "8ac458c3…",
    "page_number": 1
  },
  "provenance": {"source_path": "…/work/docs/evidence_alpha.pdf", "pdf_page_number": 1,
                 "pdf_total_pages": 3, "engine": "pdfplumber", "engine_version": "0.11.11"},
  "extraction": {"text": "FORENSIC REVIEW DEMO …", "char_count": 258,
                 "content_sha256": "bad381a1…"},
  "duplicate_of": {"seq": 1, "item_id": "SEL-001"},
  "same_page_seqs": [1, 4],
  "confirmation": null
}
```

失败行同构但 `status="failed"`，带 `failure.code`：`SOURCE_FILE_NOT_FOUND`、`SOURCE_PATH_IS_DIRECTORY`、
`SOURCE_UNREADABLE`、`PAGE_OUT_OF_RANGE`（含 `total_pages`）、`PDF_UNREADABLE`。

## 示例故事与“恢复缺页后保留已确认记录”

`demo.py` 复现的时间线（产物里用固定时间戳便于核对）：

1. **初跑 `output/run1_initial/`**：alpha 3 页、beta 仅 2 页。9 条清单中 7 条成功；
   `SEL-006`（beta 第 3 页）报 `PAGE_OUT_OF_RANGE`（实际 2 页），`SEL-009`（从未入库的 gamma）报
   `SOURCE_FILE_NOT_FOUND`。重复引用 `SEL-004≈SEL-001`、`SEL-008≈SEL-002` 各自有 `record_id`，
   但 `page_uid`/`content_sha256` 相同。
2. **签认**：调查员确认 seq 1/2/3/4（含重复条目 SEL-004），写入 `output/confirmations.json`
   与追加事件日志，并把当时台账快照复制进 `run1_initial/`。
3. **恢复缺页**：`fixtures.write_example_docs(beta_recovered=True)` 把 beta 重写为 3 页（旧 2 页档保留为
   `work/docs/evidence_beta_v1_2pages.pdf`）；alpha 由确定性写入器重建，字节不变。
4. **重跑 `output/run2_recovered/`**：用**新的 `ConfirmationLedger` 实例从磁盘重载**台账（模拟新会话），
   同一 `review_id` 与清单重跑。结果：`SEL-006` 成功读出恢复令牌 `BETA-P3-6C2D-2026`；
   旧 4 条确认按 `record_id` 自动挂回，`confirmed_at`/审核人/备注保持原值；页身份与正文指纹重验通过。
   beta 整档 SHA 因补页而变化，台账重验把它标为 `source_hash_matches=false` 的版本信号，
   而 `page_object_stable=true`——这正是“物理页可稳定对证、整档换版留痕”的区分。
5. **补认恢复页** seq 6 后台账增至 5 条，旧 4 条逐字不变；终版写入 `output/` 根目录的预览/对照/记录，
   并对全部成功记录回原档重验（`verification_report.json` 全 `ok`）。

`tests/test_forensic_review.py::test_confirmation_survives_missing_page_recovery` 以临时目录独立复现
该闭环并断言：台账跨实例读回相等、旧确认时间戳不被重跑覆盖、补认只增不改、终版 `verification_all_ok`。
另有 `test_missing_source_file_restored_with_identical_bytes` 覆盖“源档缺失→同字节恢复”时整档哈希也一致。

## 预览与机器记录怎么对照

- 人看 `output/preview.md`：每个清单条目一个小节，标题含 `seq / item_id / source_id / 实际页/总页`，
  随后是溯源行、身份 ID、重复引用说明、确认状态，以及**原样正文代码块**；失败条目是红色语义的 ❌ 失败小节。
- 机器用 `output/records.jsonl`：一行一条，字段即上述 JSON；`output/comparison.md` 是两者的逐行映射表
  （预览标题 ↔ `record_id` ↔ `page_uid` ↔ 正文指纹 ↔ 正文首行 ↔ 状态）。
- `demo_console.txt` 保存了运行时打印的等宽对照表，可与 `comparison.md` 互相对照。

## 接入真实调查清单

复用 `reviewkit.runner.run_review`：传入清单 JSON 路径（或 `Checklist` 对象）、输出目录、可选
`ConfirmationLedger` 与 `extract_kwargs`（透传给 `page.extract_text()`，例如 `layout=True`）。
读取器对每个物理页在单次运行内按 `page_uid` 缓存，重复引用不会重复解析；需要独立对证时调用
`reviewkit.reader.verify_records(records, docs_root)` 重新打开原档比对文本与哈希。
