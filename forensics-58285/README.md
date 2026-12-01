# 任务 58285 取证复现包：过期 pip-compile 锁的离线重放

对应题目 `FB-20261202-WORK-58285`（数字取证 / pip-tools）。本目录是一份
可复核的离线取证复现交付物：用一对先后不同的本地资料（T0 旧时点留存索引
与缓存、T1 当前漂移索引），真实运行工作区内的 pip-tools
（`pip-compile 0.1.dev2878`，可编辑安装自种子提交 `22ce1e7`），把结论分成
**重放可复核路径 / 无法确认路径 / 当前编译结果** 三类，每条事实都有来源。

## 先读

- [`REPORT.md`](REPORT.md) — 完整调查报告（结论、三条路径、机制解释、处置建议）。
- [`analysis/reconciliation.md`](analysis/reconciliation.md) — 自动生成的对账表：
  旧锁每个条目在 6 个运行中的命运、18 行哈希对照、缓存边与 wheel METADATA 对照。
- [`SOURCE-LEDGER.md`](SOURCE-LEDGER.md) — 来源台账：每个证据文件的角色、哈希与出处。
- [`analysis/verification-report.json`](analysis/verification-report.json) /
  [`analysis/hash-crosscheck.csv`](analysis/hash-crosscheck.csv) — 机器可读核对结果。

## 一键复现（全程离线）

```sh
# 在工作区根目录（含 .venv 与 tests/test_data/minimal_wheels 的 pip-tools 种子仓库）
bash forensics-58285/scripts/run_all.sh
```

该脚本依次执行：`scripts/prepare.py`（从种子夹具确定性构建一对资料并铸造旧锁 R0）
→ `scripts/run_matrix.py`（R1/R1b/R2/R3a-BT/R3a-LG/R3b 六个真实编译）
→ `scripts/verify.py`（哈希、缓存边、证据完整性核对）。

证据冻结（可选，把 `materials/` 与 `case/` 置为只读并生成 `EVIDENCE-SHA256.txt`）：

```sh
bash forensics-58285/scripts/freeze_evidence.sh
```

## 目录布局

- `materials/local-then-2026-11-23/` — **资料一（T0）**：事故找回的候选索引（4 个 wheel）
  + 已保存的 `depcache-cp3.12.json`（缺 `small-fake-a/0.2` 分支）+ `MANIFEST.json`/`PROVENANCE.md`。
- `materials/local-now-2026-12-02/` — **资料二（T1）**：漂移后索引（6 个 wheel，
  含同名重建的 `small-fake-a==0.2`（哈希已变）与新增 `small-fake-b==0.3`）。
- `case/requirements.old.lock` — 过期旧锁（R0 用完整 T0 候选真实铸造后冻结，含哈希）。
- `case/requirements.in` — 原始输入 `small-fake-with-unpinned-deps`。
- `runs/R0-mint-t0/` — 旧锁铸造记录（argv、stdout/stderr、exit、当次完整 depcache）。
- `runs/R1-replay-t0-saved/`、`runs/R1b-replay-t0-full/` — 重放可复核路径。
- `runs/R2-lockfeedback-t0/` — 无法确认路径（旧锁反馈到残缺 T0 证据，exit=1）。
- `runs/R3a-naive-bt-t1/`、`runs/R3a-naive-lg-t1/`、`runs/R3b-fresh-current-t1/` — 当前编译/直接重跑。
- `build/t0-full-index/` — 构建期完整 T0 索引（含原始 `a-0.2` 夹具，仅用于铸造与 R1b 方法校验）。
- `evidence-manifest.json` — 证据文件 sha256 基线；`SHA256SUMS` — 全包校验和。

所有运行均带 `--no-index -f <本地索引>` 与独立 `--cache-dir`/`PIP_TOOLS_CACHE_DIR`，
不访问网络，不写入 `materials/`、`case/` 与机器全局 pip-tools 缓存。
