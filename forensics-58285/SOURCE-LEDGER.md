# 来源台账（Source Ledger）

任务：`FB-20261202-WORK-58285`。所有路径相对于 `forensics-58285/`（除非另注）。
哈希均为 sha256；完整逐文件清单见 `evidence-manifest.json`（证据基线）与包根 `SHA256SUMS`。

## 1. 上游与种子来源（构造资料的原材料）

| 来源 | 标识 | 说明 |
| --- | --- | --- |
| 工作区 git 种子提交 | `22ce1e70d32d61eaa16cd6a2bc650976b6380204`（`Prepare local baseline for feedback-20261123-...`） | 本任务工作区 `workspace-002` 的 HEAD；pip-tools 上游快照 `52e0a3232d51c7186ed00b5c6e7a43aef4f08ba0` 之上仅加 `.feedback/`。 |
| 候选 wheel 库 | `../tests/test_data/minimal_wheels/*.whl`（git 跟踪） | 一对本地资料中全部“原始字节”候选的出处；`prepare.py` 复制它们并在 `MANIFEST.json` 逐条记录 `source`。 |
| 被测代码 | `../piptools/cache.py`（`DependencyCache`）、`../piptools/resolver.py`（`LegacyResolver._iter_dependencies`）、`../piptools/repositories/pypi.py`、`../piptools/repositories/local.py`、`../piptools/scripts/compile.py` | 复现实际调用的机制；未修改任何库代码（`git status` 仅新增本目录）。 |
| 运行环境 | CPython 3.12.11、pip 26.3、click 8.5.1、packaging 26.3、pip-tools `0.1.dev2878`（`.venv` 可编辑安装） | 见各运行 `argv.json`/`stderr.log` 与 `runs/R0-mint-t0/stderr.log`。 |

## 2. 一对先后不同的本地资料（题目要求的核心交付）

### 资料一 · T0 旧时点 `materials/local-then-2026-11-23/`

| 产物 | sha256（前 20） | 来源/角色 |
| --- | --- | --- |
| `index/small_fake_with_unpinned_deps-0.1-...whl` | `c5e79b7d1d7c9c942948…` | 种子夹具原样复制；根输入包，METADATA 声明 Requires-Dist: `small-fake-a`、`small-fake-b`（不固定版本）。 |
| `index/small_fake_a-0.1-...whl` | `5e6071ee6e4c59e0d040…` | 种子夹具原样复制；找回候选中最高的 a 版本。 |
| `index/small_fake_b-0.1-...whl` | `acdba8f8b8a816213c30…` | 种子夹具原样复制。 |
| `index/small_fake_b-0.2-...whl` | `dc59b72902c44bf4d1b5…` | 种子夹具原样复制；旧锁锁定的 `small-fake-b==0.2` 候选。 |
| `depcache/depcache-cp3.12.json` | `cca62402a6650c983d90…` | **已保存的依赖缓存证据**，piptools `DependencyCache` 格式 `__format__=1`；含 a/0.1、b/0.1、b/0.2 与根 0.1 的边，**无 `small-fake-a/0.2` 分支**。 |
| `MANIFEST.json` / `PROVENANCE.md` | `4339f8e5…` / `a0c9c49d…` | 逐候选哈希与来源说明（prepare 生成）。 |

刻意缺口：旧锁还锁定 `small-fake-a==0.2`（哈希 `33e1acd…`），但该 wheel 不在 T0 找回索引内、缓存也无该分支 → 该路径在本资料边界内不可重放复核。

### 资料二 · T1 当前时点 `materials/local-now-2026-12-02/`

| 产物 | sha256（前 20） | 来源/角色 |
| --- | --- | --- |
| `index/` 中 4 个共有 wheel（R、a-0.1、b-0.1、b-0.2） | 与资料一**逐字节相同**（哈希同上） | 种子夹具原样复制，证明两时点共享候选未变。 |
| `index/small_fake_a-0.2-...whl` | `0be14b770130a0cdbb74…` | **漂移件**：`prepare.py` 用种子原始 `small_fake_a-0.2`（`33e1acd…`）解包后加入 `small_fake_a-0.2.dist-info/DRIFT.txt` 确定性重打包；同名同版本但哈希改变，模拟“已锁候选被替换/重建”。 |
| `index/small_fake_b-0.3-...whl` | `04f6f0564a327045d697…` | 种子夹具原样复制；T1 新增的更高版本（干净重跑会选它）。 |
| `MANIFEST.json` / `PROVENANCE.md` | `72d45826…` / `217ca349…` | 逐候选哈希、漂移说明与来源。 |

## 3. 旧产物与案件输入（冻结证据）

| 产物 | sha256 | 来源 |
| --- | --- | --- |
| `case/requirements.in` | `ce27b3c626e11183b23b66ad1bc8d8d79d1373c7833be4e1ebec44b2609a6a3a` | 原始输入：`small-fake-with-unpinned-deps`。 |
| `case/requirements.old.lock` | `ef7ae0aa804a4d5bec038f73848d1b9aaf1da0185f24d4a6c1d06ce08dcaf7bb` | **过期旧锁**。由 R0 真实 `pip-compile --resolver legacy --generate-hashes` 对 `build/t0-full-index/`（含原始 a-0.2 夹具）编译生成；内含三条 pin 与哈希：a==0.2 `33e1acd…`、b==0.2 `dc59b72…`、根==0.1 `c5e79b7…`。铸造命令与日志在 `runs/R0-mint-t0/`。 |
| `build/t0-full-index/small_fake_a-0.2-...whl` | `33e1acdca3b9162e002cedb0e58b350d731d1ed3f53a6b22e0a628bca7c7c6ed` | 构建期完整 T0 索引的一部分；与种子夹具 `../tests/test_data/minimal_wheels/small_fake_a-0.2…whl` 同哈希。它是旧锁幽灵哈希的**构造来源对照**，不是事故找回缓存项。 |

## 4. 运行记录（每条都含 `argv.json`、`stdout.log`、`stderr.log`、`exit.code`、`case.json`）

| 运行 | 输入索引 | 缓存处理 | 退出码 | 关键产物/结论 |
| --- | --- | --- | --- | --- |
| `runs/R0-mint-t0/` | `build/t0-full-index`（完整 T0） | 全新缓存，piptools 写出完整 depcache（`depcache.minted.json`） | 0 | 铸造 `case/requirements.old.lock`。 |
| `runs/R1-replay-t0-saved/` | 资料一 T0 索引 | 复制保存缓存到 `cache/`（工作副本） | 0 | `out/requirements.lock`：a==0.1、b==0.2、根==0.1，三哈希全部 MATCH。 |
| `runs/R1b-replay-t0-full/` | `build/t0-full-index` | 同样复制**残缺保存缓存**；a/0.2 未命中后由 wheel METADATA 补边（写入工作缓存） | 0 | `out/requirements.lock` 与旧锁 pin+哈希逐条一致（含 a==0.2 `33e1acd…`）。 |
| `runs/R2-lockfeedback-t0/` | 资料一 T0 索引 | 保存缓存副本；旧锁预置为 `out/requirements.lock` | 1 | `stderr.log`：`ERROR: Could not find a version that satisfies ... small-fake-a==0.2 ... (from versions: 0.1)` + `DistributionNotFound`；旧锁因 lazy/atomic 写出未被破坏（`input/requirements.old-lock` 另有副本）。 |
| `runs/R3a-naive-bt-t1/` | 资料二 T1 索引 | 全新工作缓存；旧锁在场（默认 backtracking） | 1 | `stderr.log`：pip `HashMismatch`，Expected `33e1acd…` / Got `0be14b77…`（旧哈希被回溯解析器在候选构建阶段强制执行）。 |
| `runs/R3a-naive-lg-t1/` | 资料二 T1 索引 | 全新工作缓存（legacy 路径从 T1 件重新提取依赖并写缓存） | 0 | `out/requirements.lock` 仍复用旧哈希 `33e1acd…` 给 a==0.2，而 T1 实际 wheel 为 `0be14b77…` → 核对 `HASH-MISMATCH`（静默失配）。 |
| `runs/R3b-fresh-current-t1/` | 资料二 T1 索引 | 全新缓存；`--upgrade` 不加载旧锁 | 0 | `out/requirements.lock`（当前编译结果）：a==0.2 `0be14b77…`、**b==0.3 `04f6f056…`**、根==0.1 `c5e79b7…`，哈希全部 MATCH。 |

## 5. 核对产物

- `analysis/verification-report.json` — 全部机器核对结果（证据完整性、清单、18 行哈希、缓存边、幽灵归因、各运行 stderr 摘要）。
- `analysis/hash-crosscheck.csv` — 18 行“锁内哈希 ↔ 运行索引 wheel 实际 sha256”对照。
- `analysis/reconciliation.md` — 中文对账表（`verify.py` 生成）。
- `evidence-manifest.json` — `materials/` 与 `case/` 共 17 个证据文件的 sha256 基线；矩阵后 `verify.py` 复算全部一致。
- `EVIDENCE-SHA256.txt`（执行 `freeze_evidence.sh` 后生成）— 冻结证据的独立校验和。
- `SHA256SUMS` — 交付包全部文件的校验和（包根）。

## 6. 来源边界声明

本任务环境中除种子仓库外没有预置的案件素材；题目验收要求“准备一对先后不同的本地资料”，
因此一对资料与旧锁由 `scripts/prepare.py` 基于仓库自带、git 跟踪的 pip-tools 测试夹具
**确定性构建**，构建过程本身由脚本与 R0 运行记录留痕。报告中严格区分三类出处：
**留存证据**（`materials/`、`case/`、保存缓存）、**复算结果**（`runs/R1*` 与核对表）、
**当前重跑新事实**（`runs/R3*`）；构建用的完整 T0 索引仅用于方法校验与幽灵哈希的
构造层对照，不被当作事故找回的缓存项。
