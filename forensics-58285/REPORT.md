# 调查报告：过期依赖锁的离线复现与“重跑新事实”隔离

- 任务编号：`FB-20261202-WORK-58285`（题目：被固定的约束与补丁选择／解析复跑时标记不再可验证的事实）
- 调查日期：2026-12-02（沙箱运行日）；取证时点标签 T0 = 2026-11-23（种子/批次日），T1 = 2026-12-02
- 被调查工具：工作区 pip-tools 种子快照 `22ce1e70d32d61eaa16cd6a2bc650976b6380204`
  （上游 `pypa/pip-tools` `52e0a323…`，`pip-compile 0.1.dev2878`，可编辑安装于 `.venv`）
- 运行环境：CPython 3.12.11、pip 26.3、click 8.5.1、packaging 26.3；全程 `--no-index` + 本地 wheelhouse，无网络访问

## 一、结论摘要

有人面对一份过期锁 `case/requirements.old.lock`，打算直接重跑 `pip-compile`。
本次调查用**已保存的候选**（T0 找回索引，4 个 wheel）与**已保存的依赖缓存**
（`depcache-cp3.12.json`）做了隔离离线复现，并另备一对先后不同的本地资料
（T0 留存索引 vs T1 漂移索引）对照当前编译。六个真实运行 + 独立核对的结果：

1. **重放可复核的路径成立**：用 T0 留存候选 + 保存缓存副本跑 `pip-compile --resolver legacy --generate-hashes`
   （`runs/R1-replay-t0-saved/`，exit 0），旧锁中 `small-fake-b==0.2` 与根包
   `small-fake-with-unpinned-deps==0.1` 的版本和哈希被精确复现，18 行哈希对照中这些条目全部 MATCH，
   缓存依赖边与 wheel `METADATA Requires-Dist` 全部一致。
   若改用完整 T0 候选（`runs/R1b-replay-t0-full/`，缓存仍用残缺保存副本），
   连旧锁里的 `small-fake-a==0.2` 也在缓存未命中后由留存 wheel 重新提取、整锁 pin+哈希逐条复现。
2. **无法确认的路径被明确定位**：旧锁的 `small-fake-a==0.2 --hash=sha256:33e1acd…`
   在 T0 找回索引中没有对应 wheel、保存缓存没有 `small-fake-a/0.2` 分支；
   把旧锁作为现有输出反馈给同一离线重放（`runs/R2-lockfeedback-t0/`）直接失败：
   `Could not find a version that satisfies the requirement small-fake-a==0.2 ... (from versions: 0.1)`
   （exit 1，`DistributionNotFound`）。因此该历史选择**只能由旧锁文本及其内嵌哈希作证**，
   不能由缓存/候选重放恢复；按题目要求给出部分结果，而不是用当前索引或合理默认补齐。
3. **当前编译结果与“重跑才出现的事实”已隔离**：对漂移后的 T1 索引做干净升级编译
   （`runs/R3b-fresh-current-t1/`，exit 0）得到当前锁：`small-fake-a==0.2` 对应**重建件**
   哈希 `0be14b77…`（≠旧锁 `33e1acd…`），并新选 `small-fake-b==0.3`（`04f6f056…`）。
   同事式“带旧锁直接重跑”的两种解析器表现都被记录：默认 backtracking 被 pip 的
   `HashMismatch` 硬拦截（`runs/R3a-naive-bt-t1/`，exit 1，Expected `33e1acd…` / Got `0be14b77…`）；
   legacy + 默认 `--reuse-hashes` 则 exit 0 并把旧哈希静默套到重建件上
   （`runs/R3a-naive-lg-t1/out/requirements.lock`，核对判定 `HASH-MISMATCH`）——
   这正是“直接重跑”最危险的失效模式。

一句话：**旧锁的大部分决策可离线复核；唯独 `small-fake-a==0.2` 分支在留存证据内不可确认；
当前索引的漂移会在重跑中产生新哈希/新版本，这些只能记为“重跑事实”，不得回填为历史结论。**

## 二、案件设定与证据分层

- 原始输入 `case/requirements.in` 只有一行 `small-fake-with-unpinned-deps`；
  该根包 wheel 的 `METADATA` 声明 `Requires-Dist: small-fake-a` 与 `Requires-Dist: small-fake-b`
  （均不固定版本），因此锁的具体 pin 取决于编译时点本地索引里的最高稳定候选与依赖缓存。
- 旧锁 `case/requirements.old.lock`（sha256 `ef7ae0aa…`）记录的历史组合为：
  `small-fake-a==0.2`（`33e1acd…`）、`small-fake-b==0.2`（`dc59b729…`）、
  `small-fake-with-unpinned-deps==0.1`（`c5e79b7d…`），均带 `--hash` 与 `# via` 来源注释。
- 证据分三层，全部在 `SOURCE-LEDGER.md` 登记来源：
  - **留存证据（只读）**：`materials/local-then-2026-11-23/`（找回候选 4 wheel + 保存 depcache + 清单）、
    `case/requirements.old.lock`、`case/requirements.in`。矩阵只读取它们；每个运行的缓存都是
    `runs/<ID>/cache/` 下的**工作副本**，证据缓存本身的 sha256 在矩阵前后由 `verify.py` 比对
    `evidence-manifest.json`，17 个文件全部一致。
  - **复算结果**：`runs/R1*` 的锁、日志与 `analysis/` 核对表。
  - **当前重跑事实**：`runs/R3*` 针对 `materials/local-now-2026-12-02/` 的结果。
- 诚实边界：本环境没有任务方预置的案件素材；题目验收明确要求“准备一对先后不同的本地资料”，
  故资料对与旧锁由 `scripts/prepare.py` 基于种子仓库自带、git 跟踪的极小测试夹具
  （`tests/test_data/minimal_wheels/`）确定性构建，构建与铸造过程本身留痕（R0）。
  这与本题设计（`drafts/piptools.txt` 末行 `X|F|解析复跑时标记不再可验证的事实`：
  “用已保存的候选和依赖缓存做离线复现……准备一对先后不同的本地资料”）一致。

## 三、一对先后不同的本地资料

| 维度 | 资料一 T0 `materials/local-then-2026-11-23/` | 资料二 T1 `materials/local-now-2026-12-02/` |
| --- | --- | --- |
| 角色 | 锁生成/调查时找回的历史本地候选 + 保存依赖缓存 | 当前重跑时的漂移后本地索引 |
| 候选 | 根 `with-unpinned-deps 0.1`、`a 0.1`、`b 0.1`、`b 0.2`（4 个） | 上述 4 个**同字节** wheel + 重建 `a 0.2`（新哈希 `0be14b77…`）+ 新增 `b 0.3`（6 个） |
| 缓存 | `depcache/depcache-cp3.12.json`（`__format__=1`；缺 `a/0.2` 分支） | 无保存缓存；R3 各运行使用全新工作缓存 |
| 关键变化 | 旧锁幽灵 pin `a==0.2` 的候选不在归档内 | 同名 `a-0.2` 被替换为不同字节工件；`b` 出现更高版本 0.3 |
| 可对照性 | 每个 wheel 的 sha256/大小/来源在 `MANIFEST.json`；`verify.py` 复算一致 | 同左；共有 wheel 哈希与 T0 完全相同，漂移件与新增件哈希独立记录 |

T0 保存缓存内容（与 `piptools/cache.py` 的 `DependencyCache` 磁盘格式一致）：

```json
{"__format__": 1, "dependencies": {
  "small-fake-a": {"0.1": []},
  "small-fake-b": {"0.1": [], "0.2": []},
  "small-fake-with-unpinned-deps": {"0.1": ["small-fake-a", "small-fake-b"]}}}
```

## 四、路径一：重放可复核的路径

**R1（主复现）** 命令等价于（完整 argv 见 `runs/R1-replay-t0-saved/argv.json`）：

```sh
pip-compile --no-index \
  -f forensics-58285/materials/local-then-2026-11-23/index \
  --resolver legacy --generate-hashes \
  --cache-dir runs/R1-replay-t0-saved/cache \
  --output-file runs/R1-replay-t0-saved/out/requirements.lock \
  runs/R1-replay-t0-saved/input/requirements.in
```

机制对应：`piptools/scripts/compile.py:495` 用 `DependencyCache(cache_dir)` 装载保存缓存；
`piptools/resolver.py:478-488` 的 `LegacyResolver._iter_dependencies` 对命中缓存的 pinned 需求
直接采用留存依赖边，未命中才经 `PyPIRepository.get_dependencies` 检查 wheel 并回写**工作缓存**。
R1 中所有被选中版本均缓存命中，运行后工作缓存与种子一致（无证据写入）。

结果（`runs/R1-replay-t0-saved/out/requirements.lock`，exit 0）：

```text
small-fake-a==0.1 \
    --hash=sha256:5e6071ee6e4c59e0d0408d366fe9b66781d2cf01be9a6e19a2433bb3c5336330
small-fake-b==0.2 \
    --hash=sha256:dc59b72902c44bf4d1b5679310edfe4a7a4db03e3c7b2cd120a82953419ebd3c
small-fake-with-unpinned-deps==0.1 \
    --hash=sha256:c5e79b7d1d7c9c942948c0bdc618d2caf25c6f7621c20698381d1838a1ee6e28
```

独立核对（`analysis/hash-crosscheck.csv`）：三个哈希分别等于 T0 索引内对应 wheel 的
sha256（`MATCH`）；缓存四条边与各 wheel `METADATA` 的 `Requires-Dist` 规范化后完全一致
（`analysis/reconciliation.md` 的缓存边表，全部 ✅）。与旧锁对照：`b==0.2` 与根包
三条 pin 中两条（版本+哈希）完全相同；`a` 因归档内最高仅 0.1 而重放为 `a==0.1`——
这一差异正是通向路径二的边界标记。

**R1b（方法校验 / 完整历史重放）** 把索引换成构建期完整 T0（`build/t0-full-index/`，
含原始 `a-0.2` 夹具），缓存仍复制那份**残缺保存缓存**。`a==0.2` 在缓存中未命中，
`_iter_dependencies` 转而检查留存 wheel（其无 Requires-Dist）并把 `a/0.2: []`
写入运行工作缓存；编译成功，`runs/R1b-replay-t0-full/out/requirements.lock`
与旧锁的三条 pin、三个哈希**逐条一致**（a `33e1acd…`、b `dc59b72…`、根 `c5e79b7…`，
核对全 MATCH）。这证明：工具链与重放方法忠实于历史决策；只要候选与缓存齐备，
旧锁可端到端复核；缺口来自证据恢复不全，而非方法或工具偏差。

## 五、路径二：无法确认的路径（部分结果）

旧锁条目 `small-fake-a==0.2 --hash=sha256:33e1acdca3b9162e002cedb0e58b350d731d1ed3f53a6b22e0a628bca7c7c6ed`
在案件留存证据内的状态（`analysis/verification-report.json` 的 `ghost_path`）：

- T0 找回索引 `materials/local-then-2026-11-23/index/` 中**没有** `small_fake_a-0.2…whl`
  （`t0_saved_index_has_a02: false`）；
- 保存 depcache 中 `small-fake-a` 只有 `0.1` 键（`saved_depcache_has_a02_branch: false`）；
- 反馈式重放 R2（旧锁预置为 `out/requirements.lock`，经
  `piptools/scripts/compile.py:327-355` 的 `LocalRequirementsRepository` 把旧 pin 作为
  现有约束优先）exit 1，关键日志（`runs/R2-lockfeedback-t0/stderr.log`）：

  ```text
  ERROR: Could not find a version that satisfies the requirement small-fake-a==0.2
    (from small-fake-with-unpinned-deps==0.1->-r .../R2-lockfeedback-t0/input/requirements.in (line 1))
    (from versions: 0.1)
  pip._internal.exceptions.DistributionNotFound: No matching distribution found for small-fake-a==0.2 ...
  ```

  失败发生在 `LegacyResolver._iter_dependencies` → `PyPIRepository.get_dependencies`
  → pip 旧版依赖解析为 `a==0.2` 准备候选时；工作缓存未被写入幽灵分支（失败先于
  `dependency_cache[ireq] = ...` 赋值），证据缓存亦未改动。pip-compile 的 lazy+atomic
  输出（`piptools/_compat/_click_compat.py:13-25`）保证失败时预置旧锁不被截断，
  R2 的 `out/requirements.lock` 与 `input/requirements.old-lock` 均为旧锁原样副本。

因此该路径的证据定级为 **RECORD-ONLY（仅留存记录可证）/ UNCONFIRMABLE（重放链不可复核）**：
我们能确认“旧锁文本在 R0 铸造时确实写下了这个 pin 与哈希”（旧锁文件本身、R0 记录、
`SOURCE-LEDGER`），但不能用已保存候选/缓存重新推出它，也不应把 T1 的重建件当作同一历史工件。

**可提供的部分结果与构造层对照**：旧锁幽灵哈希 `33e1acd…` 恰好等于种子夹具
`../tests/test_data/minimal_wheels/small_fake_a-0.2-py2.py3-none-any.whl` 的 sha256
（`ghost.lock_hash_equals_seed_fixture: true`），而 T1 重建件哈希为 `0be14b77…`
（`lock_hash_equals_t1_rebuilt: false`）。这说明在本演练的**构造来源层**可以指认
T0 原始候选就是该夹具字节；但该夹具属于仓库测试库/构建原材料，不在事故找回的缓存或
候选归档边界内，所以正式取证结论仍把 `a==0.2` 标为“旧记录作证、重放不可确认”，
并建议下一步从历史 wheelhouse / CI 缓存 / 构建机回收 `small_fake_a-0.2` 原始文件后再复核。
按题目要求，不做“合理默认补全”（不臆造缓存边、不假定同名版本即同一工件、不混用时点）。

## 六、路径三：当前编译结果与直接重跑的对照

**R3b — 当前编译结果（干净、升级、T1 索引）**：

```sh
pip-compile --no-index -f materials/local-now-2026-12-02/index \
  --resolver backtracking --generate-hashes --upgrade \
  --cache-dir runs/R3b-fresh-current-t1/cache \
  --output-file runs/R3b-fresh-current-t1/out/requirements.lock \
  runs/R3b-fresh-current-t1/input/requirements.in
```

exit 0，输出（`runs/R3b-fresh-current-t1/out/requirements.lock`）：

```text
small-fake-a==0.2 \
    --hash=sha256:0be14b770130a0cdbb745ad7462652691ed1d192c02377a027c8ecd8429e817b
small-fake-b==0.3 \
    --hash=sha256:04f6f0564a327045d697f8796fb75df16ee6499460599760faf027954eb4bbdf
small-fake-with-unpinned-deps==0.1 \
    --hash=sha256:c5e79b7d1d7c9c942948c0bdc618d2caf25c6f7621c20698381d1838a1ee6e28
```

三哈希与 T1 实际 wheel 全部 MATCH。相对旧锁，当前结果的**新事实**是：
(a) `a==0.2` 背后的文件已被替换/重建（哈希 `33e1acd→0be14b77`，版本号未变，纯文本 diff
看不到版本变化但文件身份已变）；(b) 新增候选使 `b` 从 `0.2` 升到 `0.3`。这些只属于 T1 重跑时点。

**R3a-BT — 同事式直接重跑（旧锁在场 + 当前默认 backtracking + 哈希）**：
旧锁预置为输出，pip-tools 默认（无 `--upgrade`）经 `LocalRequirementsRepository`
把旧 pin（连同 `--hash` 选项解析出的 hash_options）作为兼容约束传入 resolvelib
（`piptools/resolver.py:571-587, 668-672`）。在 T1 重建件上构建候选时，pip 哈希校验
直接失败（`runs/R3a-naive-bt-t1/stderr.log`，exit 1）：

```text
pip._internal.exceptions.hashes.HashMismatch: THESE PACKAGES DO NOT MATCH THE HASHES ...
    small-fake-a==0.2 from file://.../materials/local-now-2026-12-02/index/small_fake_a-0.2-...whl
        Expected sha256 33e1acdca3b9162e002cedb0e58b350d731d1ed3f53a6b22e0a628bca7c7c6ed
             Got        0be14b770130a0cdbb745ad7462652691ed1d192c02377a027c8ecd8429e817b
```

这是当前工具链对“锁哈希与候选文件不一致”的安全拦截，错误信息本身精确定位了漂移。

**R3a-LG — 同样直接重跑但 `--resolver legacy`（本题缓存机制所在路径）**：
legacy 解析只通过 `LocalRequirementsRepository.find_best_match` 复用旧版本选择，
依赖提取用的是输入侧新建的无哈希约束；哈希阶段 `LocalRequirementsRepository.get_hashes`
（`piptools/repositories/local.py:88-99`）在 `--reuse-hashes`（默认 True，
`piptools/scripts/options.py:284-292`）下直接返回旧锁哈希。结果 exit 0，
`runs/R3a-naive-lg-t1/out/requirements.lock` 文本上与旧锁几乎相同，仍写
`a==0.2 --hash=sha256:33e1acd…`；而核对脚本对照 T1 wheel 判定该行 `HASH-MISMATCH`
（实际 `0be14b77…`）。运行工作缓存还从新工件提取了 `a/0.2: []`（见
`runs/R3a-naive-lg-t1/cache/depcache-cp3.12.json`），形成“缓存已指向新件、输出哈希却属于旧件”
的撕裂状态。**这说明：不做独立哈希对照的“直接重跑”在 legacy+哈希复用组合下可能产出
看似成功、实则哈希失效的锁；版本号不变会掩盖候选替换。**

## 七、事实分类总账

| 事实 | 分类 | 唯一/主要来源 | 复核方式 |
| --- | --- | --- | --- |
| 旧锁存在且内容为 a0.2/b0.2/根0.1 及三哈希 | 留存证据 | `case/requirements.old.lock`（`ef7ae0aa…`）、R0 记录 | sha256 + 解析 |
| T0 保存缓存的四条依赖边 | 留存证据 | `materials/local-then-…/depcache/depcache-cp3.12.json`（`cca62402…`） | 与 wheel METADATA 对照（全部一致） |
| `b==0.2`、根==0.1 的历史选择 | **重放可复核** | R1/R1b 输出 + T0 wheel 哈希 | 锁哈希==wheel sha256；缓存边==METADATA |
| `a==0.2` 的历史选择与 `33e1acd…` 哈希 | **仅旧记录可证 / 重放不可确认** | 旧锁文本；R2 失败日志；构造层对照种子夹具 | R2 `DistributionNotFound (from versions: 0.1)`；种子夹具哈希相等仅为构造对照 |
| T1 的 `a-0.2` 是不同字节重建件（`0be14b77…`） | **重跑/当前事实（漂移）** | `materials/local-now-…/index/small_fake_a-0.2.whl` + MANIFEST | sha256；R3a-BT 的 HashMismatch；R3b 哈希 MATCH |
| T1 新增 `b==0.3` 并被干净编译选中 | **重跑/当前事实** | `runs/R3b…/out/requirements.lock` + `b-0.3` wheel（`04f6f056…`） | 哈希 MATCH；旧锁无此 pin |
| 直接重跑在 BT 下被哈希拦截 / 在 LG 下静默复用旧哈希 | **工具行为事实（本次运行观测）** | `runs/R3a-naive-bt-t1/stderr.log`、`runs/R3a-naive-lg-t1/out/requirements.lock` | 退出码、堆栈、`hash-crosscheck.csv` |
| 环境为 pip 26.3 / Python 3.12.11 / pip-tools 0.1.dev2878 | 环境事实 | 各运行日志与 `pip-compile --version` | 命令记录 |

## 八、如何复核本包

```sh
cd <workspace-002>
bash forensics-58285/scripts/run_all.sh        # 确定性重建资料 + 六运行 + 核对（离线）
cat forensics-58285/analysis/reconciliation.md # 人读对账
cat forensics-58285/analysis/hash-crosscheck.csv
bash forensics-58285/scripts/freeze_evidence.sh # 可选：冻结证据为只读并生成 EVIDENCE-SHA256.txt
```

- 每条运行的精确命令在 `runs/<ID>/argv.json`，工作目录在 `cwd.txt`，
  退出码在 `exit.code`，完整输出在 `stdout.log`/`stderr.log`。
- `scripts/verify.py` 只读取产物、不调用编译器；可单独反复运行。
- 全包校验和见 `SHA256SUMS`；证据基线见 `evidence-manifest.json`。
- 未修改 `piptools/` 与测试代码；工作区 `git status` 仅显示新增 `forensics-58285/`。
  任务基线测试（`.feedback/README.md` 规定的三个文件）仍可按该 README 运行。

## 九、处置建议

1. **不要把直接重跑的结果当作历史锁的复现**：先冻结旧锁、保存缓存与候选索引，
   用隔离 `PIP_TOOLS_CACHE_DIR`/`--cache-dir` 与 `--no-index -f <留存索引>` 重放（本包 R1/R1b 流程）。
2. 对 `small-fake-a==0.2` 这类“锁里有、候选归档与缓存里没有”的条目，标记为不可确认，
   向历史 wheelhouse/CI 缓存/构建机回收原始工件并核对哈希后再决定是否采纳；
   禁止用当前同名版本或缓存默认值补齐。
3. 重跑当前索引时优先用 `--upgrade` 生成“当前结果”单独存档（R3b 模式），
   与历史重放产物分目录、分报告保管；两者差异（含同版本不同哈希）即为“重跑才出现的事实”。
4. 带哈希的锁在漂移索引上：默认 backtracking 的 HashMismatch 是有效拦截，应据此追查工件替换；
   若使用 legacy 解析器与哈希复用，必须额外执行独立的“锁哈希 ↔ 实际候选 sha256”核对
   （本包 `verify.py` 的做法），防止陈旧哈希被静默沿用。
5. 对安全台账而言，应把“版本 pin、哈希、候选来源（哪个本地索引/wheelhouse）、缓存分支”
   四元组一起存档；版本号不变不代表交付文件不变（本次 `a==0.2` 即为实例）。
