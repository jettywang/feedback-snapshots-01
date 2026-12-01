# 离线取证批量导出示例(forensics-batch)

用 pdfplumber 现有提取接口(`page.objects` / `page.extract_text()`),
对一批小 PDF 逐档逐页导出**对象清单**,支持中途中断与按"获准原档"恢复,
并生成可逐项复核的文件清单。全程本地运行,无网络依赖。

## 目录结构

```
batch.json            批次定义: 各原档的标记页范围
batch_export.py       导出 / 恢复 / 复核工具(仅依赖 pdfplumber + 标准库)
run_demo.sh           一键演示三种场景并复核
evidence/             示例原档(取自 tests/pdfs 的小 PDF)
results/              演示产物(可随时删除,重跑 run_demo.sh 再生成)
  run1-normal/        场景一: 正常导出,全部 complete
  run2-interrupted/   场景二: 导出 3 页后中断,doc-b 只完成第 1 页
  run3-resumed/       场景三: 从 run2 副本恢复,仅继续获准的 doc-b
```

## 部署与使用

```sh
pip install pdfplumber          # 或用仓库根目录的 .venv

# 全新导出
python batch_export.py export --batch batch.json --outdir results/run1

# 中断后恢复: 必须点名获准原档,其余档一律不动
python batch_export.py resume --batch batch.json --outdir results/run1 \
    --only-doc doc-b

# 值班复核: 按 MANIFEST.csv 逐项重算 SHA-256
python batch_export.py verify --outdir results/run1
```

`export` 的 `--fail-after-pages N` 仅用于演示中断(导出 N 页后以
退出码 2 停止);中断前会把清单按最后一致状态落盘。

## 批次与状态语义

- `batch.json` 中每档有 `tag`、原档路径和**标记页范围**(如 `"1-2"`)。
- 原档身份 = 文件内容的 SHA-256(`doc_id`),完成状态以
  `(doc_id, page)` 为键记录在 `state.json`(每页写完即原子落盘)。
  因此**不同原档的同页号互不混淆**:doc-a 已完成第 1–2 页,恢复
  doc-b 时其第 2 页仍会被独立导出,不会被 doc-a 的完成记录抵掉。
- `resume` 只处理 `--only-doc` 指定的那一份;未获准的档(如 doc-c)
  保持 `pending`,不会被触碰。恢复前会重算原档哈希,与记录不符即拒绝,
  防止原档被调换后续写。
- 每档状态: `pending` / `in_progress` / `complete`,见 `manifest.json`
  的 `marked_pages`、`pages_completed`、`pending_pages`、`objects_emitted`
  —— 中断后值班人员据此判断"第一份可核对到什么程度"。

## 产物与逐项复核

每个 run 目录内:

- `objects-<tag>.csv` — 逐对象清单: 所属 doc_id、页、序号、类型、
  坐标、文本及该对象的 SHA-1。
- `pages/<tag>-p<N>.txt` — 每页提取文本。
- `manifest.json` — 各档标记范围、已完成页、每页对象数与页级 SHA-256、
  完成状态。
- `MANIFEST.csv` — 上述全部产物文件的路径 + SHA-256 + 字节数,
  `verify` 子命令据此逐项复核(清单不含自身)。
- `state.json` — 断点续传状态,也在复核范围内。

演示末尾会把 run1(一次跑完)与 run3(中断后恢复)的 doc-a/doc-b
产物逐一 `diff`,二者完全一致,证明恢复不重不漏。
