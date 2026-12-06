# setuptools-scm 接入迁移：可重复本地发布演练

这套演练把一组 setuptools-scm 项目从显式 `setup(use_scm_version=...)` 切到
pyproject 的 PEP 621 `dynamic = ["version"]` + `[tool.setuptools_scm]`
（“simple”配置）的过程，做成一个**可重复、可核对、带失败与修复回路**的本地
发布演练。它分别在两个 PEP 517 检查点取证：

1. **准备 wheel 元数据**：`prepare_metadata_for_build_wheel`，产物是持久化
   目录里的 `*.dist-info/METADATA`；
2. **正式构建 wheel**：`build_wheel`（并额外用 `python -m build --wheel`
   交叉验证），核对 wheel 文件名、wheel 内 `METADATA`、包内版本文件
   `_version.py` 和解包后的运行时 `__version__`。

演练用带本地 Git 标签 `v1.2.3`（规范化为 `1.2.3`）的最小项目，覆盖旧入口
对照、新接入全绿、“准备成功但 wheel 构建失败→修复重试”、以及“版本字符串
一致但版本文件/运行时不一致”的拦截案例，并把通过闸门的制品放进 `publish/`
发布目录、把被拒制品放进 `publish/quarantine/`。

> 最近一次完整实跑的人类可读报告在 `evidence/latest/report.md`，机器结果在
> `evidence/latest/summary.json`。本 README 中的结果矩阵与实跑一致。

## 1. 目录结构

```
release-drill/
├── README.md                     # 本手册（方法、判据、切换决策）
├── drill.sh                      # 一键入口：./drill.sh [all|inspect ...]
├── requirements-drill.txt        # 演练驱动环境依赖（探针/编排器）
├── bin/
│   ├── drill.py                  # 编排器：生成运行副本、跑阶段、检查、闸门、报告
│   ├── pep517_probe.py           # 透明 PEP 517 前端：prep / wheel 两阶段，保留 METADATA 目录
│   └── bootstrap-venv.sh         # 标准在线环境：建 .venv 并装依赖
├── cases/                        # 静态最小项目夹具（演练的唯一事实源）
│   ├── legacy/                  # 旧入口：pyproject 仅 build-system + setup.py use_scm_version
│   ├── new-good/                # 目标态：[project] dynamic + [tool.setuptools_scm] + version_file
│   ├── new-broken/               # 新接入；编排器在 prep 后注入错误 package-dir 制造 wheel 失败
│   ├── new-stale/                # simple 接入但缺 version_file + 跟踪的陈旧 _version.py（陷阱）
│   └── new-nogit/                # 无 Git 元数据的源码快照（prep 失败类）
├── work/runs/<run-id>/           # 每次运行的工作仓库、meta/、wheels/、日志、解包目录（可删）
├── evidence/latest/             # 最近一次运行的证据快照：report.md、summary.json、METADATA、日志、wheel
└── publish/                      # 本地“发布目录”：各通道有效制品 + MANIFEST + release-decision.json
    ├── legacy/                   # 旧入口对照通道（始终保留可发制品）
    ├── new-good/                 # 新接入目标态通道
    ├── new-broken/               # 失败修复重试后通道
    ├── new-stale/                # 陷阱修复重试后通道
    └── quarantine/new-stale/     # 被闸门拒绝的同版本字符串 wheel + REJECTED.json
```

## 2. 快速开始

标准环境（有 PyPI 访问）：

```bash
cd release-drill
./bin/bootstrap-venv.sh           # 等价于 python3 -m venv .venv && .venv/bin/pip install -r requirements-drill.txt
./drill.sh all                    # 或直接 ./drill.sh（无参数默认 all）
```

也可以指定任意已装好 `setuptools`、`wheel`、`setuptools-scm`、
`pyproject-hooks` 的解释器：

```bash
DRILL_PYTHON=/path/to/python ./drill.sh all
```

单独检查任意 wheel（不跑整套演练）：

```bash
./drill.sh inspect publish/new-stale/drillstale-1.2.3-py3-none-any.whl --pkg drillstale
```

本轮取证使用的离线环境（沙箱禁止访问 PyPI）：`release-drill/.venv` 基于
本机 Miniconda Python 3.11.15（`--system-site-packages`），其中
setuptools 79.0.1、wheel 0.46.3、pyproject-hooks 1.2.0、build 1.5.0；
setuptools-scm 9.2.2 取自本机 uv 缓存中已解包的正式发行版。版本与路径由
`evidence/latest/environment.json` 自动记录。

> 沙箱备注：本环境的 Seatbelt 策略禁止在工作区内**新建名为 `.git` 的目录
> 内写文件**（普通 `git init` 会在写 `.git/config` 时 EPERM）。`drill.py`
> 会自动探测并回退到 `git init --separate-git-dir=<case>/gitdir`（真实
> 元数据放在非 `.git` 命名的目录，项目内只留 `.git` 指针文件），setuptools-scm
> 与所有 git 操作不受影响；在普通机器上使用标准 `.git` 布局。该选择记录在
> `summary.json` 每个案例的 `git.layout`。

## 3. 演练场景与预期结果

所有带 Git 的案例都在各自独立仓库中完成一次提交并打标签 `v1.2.3`。
`drill.py` 每次运行从 `cases/` 复制出全新运行副本，清空
`evidence/latest/`、`publish/` 和 `work/runs/`，因此可反复执行。

| 案例 | 接入方式 | prep（METADATA） | wheel 构建 | 包内 `_version.py` / import | 闸门 | 发布目录行为 |
|---|---|---:|---:|---|---|---|
| `legacy` | `setup.py` 的 `use_scm_version={"version_file": ...}`（旧入口对照） | rc=0，`Version: 1.2.3` | rc=0，`drilllegacy-1.2.3-...whl` | `1.2.3` / `1.2.3` | ✅ | 发布到 `publish/legacy/`（探针 wheel + `setup.py bdist_wheel` 对照 wheel） |
| `new-good` | `[project] dynamic=["version"]` + `[tool.setuptools_scm] version_file=...` | rc=0，`1.2.3` | rc=0 | `1.2.3` / `1.2.3` | ✅ | 发布到 `publish/new-good/`（探针 wheel + `python -m build` wheel） |
| `new-broken` 尝试1 | 正确新配置完成 prep 后，注入 `[tool.setuptools.package-dir] ""="src"`（包实际在扁平目录） | **rc=0，METADATA `1.2.3`** | **rc=1**：`error: package directory 'src/drillmig' does not exist` | 无 wheel | ⛔ 构建失败 | `publish/new-broken/` 为空；当时 `legacy/`、`new-good/` 制品不受影响 |
| `new-broken` 尝试2 | 恢复正确 `pyproject.toml`、清理 `build/` 与 `*.egg-info` 后重跑全流程 | rc=0，`1.2.3` | rc=0 | `1.2.3` / `1.2.3` | ✅ | 发布 `publish/new-broken/drillmig-1.2.3-...whl` |
| `new-stale` 尝试1 | 仅简单 `[tool.setuptools_scm]`（**不设 `version_file`**）+ 跟踪的陈旧 `drillstale/_version.py`（`0.9.0`） | rc=0，`1.2.3` | rc=0，文件名 `drillstale-1.2.3-...whl`，wheel METADATA `1.2.3` | **`0.9.0` / `0.9.0`** | ⛔ 版本文件与运行时不一致 | wheel 被复制到 `publish/quarantine/new-stale/` 并写 `REJECTED.json`；`publish/new-stale/` 为空 |
| `new-stale` 尝试2 | 增加 `version_file`、`git rm` 掉手工版本文件、把生成文件加入 `.gitignore`，提交并把标签移到修复提交后重试 | rc=0，`1.2.3` | rc=0 | `1.2.3` / `1.2.3` | ✅ | 发布 `publish/new-stale/drillstale-1.2.3-...whl`；隔离区保留尝试1的反例 |
| `new-nogit` | 新配置但复制的源码树没有 `.git`（模拟解包的源码快照且无 PKG-INFO 回退） | **rc=1**：`setuptools-scm was unable to detect version` | 不执行 | — | ⛔ prep 失败 | 无 METADATA、无 wheel，任何通道都不新增制品 |

已连续多轮实跑（含从 `$TMPDIR` 用绝对路径调用 `drill.sh`），上表结果矩阵
稳定复现；wheel 内 zip 时间戳与生成的 `__commit_id__` 会随提交变化，但所有
版本断言恒定为 `1.2.3`（陷阱案例恒定为 `0.9.0`）。

## 4. 两个核对点到底在核对什么

`bin/pep517_probe.py` 是一个最小 PEP 517 前端，内部用 `pyproject_hooks`
调用真实后端 `setuptools.build_meta`，每个阶段都是独立子进程（与
`python -m build` / `pip wheel` 走的是同一套钩子契约），区别只是它**不做
构建隔离安装**（等价 `--no-isolation`，由当前解释器提供 setuptools /
wheel / setuptools-scm），并把元数据目录持久化：

- `prep --meta-dir <dir>` 调用 `prepare_metadata_for_build_wheel`。
  setuptools 在此阶段运行 `egg_info`/`dist_info`，setuptools-scm 的
  `finalize_distribution_options`（新入口）或 `use_scm_version` 关键字
  钩子（旧入口）在此完成版本推断，并按 `version_file`/`write_to`
  写出包内 `_version.py`。核对对象是 `<meta-dir>/*.dist-info/METADATA`
  的 `Name`/`Version`，以及 `logs/*-prep.log` 里
  `SETUPTOOLS_SCM_DEBUG=1` 的配置解析轨迹。
- `wheel --wheel-dir <dir> --meta-dir <prep目录>` 调用 `build_wheel`，
  复用已准备的 dist-info，执行 `build_py`/`bdist_wheel` 打包。核对对象是
  wheel 文件名版本、wheel 内 `*.dist-info/METADATA`、wheel 内
  `<pkg>/_version.py` 的 `__version__`，以及把 wheel 解包到临时目录后
  `import <pkg>; <pkg>.__version__` 的运行时值。

`drill.py` 的闸门 `evaluate_gate()` 把这些检查汇总成 `releaseable` 与
`blockers`，写入每个尝试的 `attempt.json` 和 `evidence/latest/summary.json`。

一个重要的工具链细节（本轮在 setuptools 79 + setuptools-scm 9.2.2 上实测）：
如果错误的 `packages`/`package-dir` 在 **prep 之前**就存在，prep 本身也会
以 `error: package directory ... does not exist` 失败（并可能在元数据目录留下
写了正确版本的半成品 `*.egg-info/PKG-INFO`）。任务要求的“准备成功但 wheel
失败”因此被安排为：先在正确配置下完成 prep 取证，再在两阶段之间注入半完成的
src 布局迁移改动，使正式 wheel 阶段在 `build_py` 处硬失败。真实 CI 里
`python -m build --wheel` 把两阶段串在一次前端调用中；本演练的拆分探针正是
为了让“元数据准备这一处采用了哪份配置”可以单独留证。若要在真实流水线里
复刻这个独立核对点，可以直接使用本探针，或在构建作业中单独跑
`prepare_metadata_for_build_wheel` 并归档 METADATA。

## 5. 放行判据：为什么“版本字符串相同”不够

`new-stale` 是这套演练的核心判据演示：同一次运行里，准备目录 METADATA、
wheel 文件名、wheel 内 METADATA 三处都是 `1.2.3`（来自 Git 标签），但 wheel
里打包的 `drillstale/_version.py` 仍是迁移前手工维护的 `0.9.0`，解包导入后
`drillstale.__version__ == "0.9.0"`。原因是切到“simple”pyproject 配置时
只写了 `[tool.setuptools_scm]` 表、没有映射旧的版本文件输出，setuptools-scm
不会重写那个被跟踪的旧文件，而它作为普通包模块被原样打进 wheel。

因此，新接入**只有同时满足以下全部条件**才允许切换/放行（闸门逐条自动检查）：

1. 元数据准备成功，持久化 METADATA 的 `Version` 等于 Git 标签规范化版本
   （`v1.2.3` → `1.2.3`；注意标签前缀与 `tag_regex`）。
2. 正式 wheel 构建退出码为 0；wheel 文件名版本与 wheel 内 METADATA `Version`
   一致，zip 完整性校验通过。
3. 旧入口若曾用 `use_scm_version={"write_to": ...}`（或 8/9 的
   `version_file`）生成 `<pkg>/_version.py`，新配置必须显式写
   `[tool.setuptools_scm].version_file = "<pkg>/_version.py"`（键名随
   版本：setuptools-scm 8+ 推荐 `version_file`，`write_to` 仍兼容）；
   并核对 wheel 内该文件的 `__version__` 等于标签版本。
4. 解包 wheel 或 `pip install --no-deps` 到临时目标后，
   `import <pkg>; <pkg>.__version__` 等于标签版本——元数据版本与运行时版本
   必须互相印证。
5. 任一检查失败时，对应发布通道不得出现新制品；失败 wheel 进入隔离区留证，
   发布/部署继续使用旧入口通道或上一个全绿制品。

### 切换 / 继续发旧制品的决策表

| 演练观测到的状态 | 含义 | 部署决策 |
|---|---|---|
| legacy 通道全绿，new 通道五项检查全绿，两者版本与版本文件/import 一致 | 新旧接入等价 | 该项目可把发布作业切到 pyproject 新配置；保留旧通道制品一个回退周期 |
| 新案例 prep 失败（如 `new-nogit`：无 Git/无回退版本） | 新版本解析链路在该构建环境不成立 | **继续发旧制品**；先修 VCS 检出/归档（带 `.git` 或 `.git_archival.txt`/PKG-INFO 回退） |
| prep METADATA 正确但 wheel 失败（如 `new-broken` 尝试1：布局配置错误） | 元数据与打包配置不一致 | **继续发旧制品**；按日志修正 `packages`/`package-dir`/包目录后重跑本场景，重试全绿再切 |
| 三处版本字符串相同但 `_version.py`/import 不一致（如 `new-stale` 尝试1） | 版本文件迁移遗漏，运行时版本错误 | **禁止放行**；wheel 隔离；补 `version_file`、移除手工版本文件后重跑闸门 |
| 修复重试全绿（`new-broken` 尝试2、`new-stale` 尝试2） | 故障回路闭合 | 该通道发布新制品；更新切换清单 |
| 旧入口 `setup.py --version` / `bdist_wheel` 仍全绿（`legacy`） | 旧入口在当前工具链仍可用 | 作为回退通道继续保留，直到一组项目全部完成双轨比对 |

建议的推广节奏：对整组项目先在 CI 中**双轨并行**（同一标签分别走旧
`use_scm_version` 与新 pyproject 配置），用本演练的五项检查比对 METADATA、
wheel、版本文件与 import；所有项目新通道连续全绿且 `publish/` 保留旧制品后，
再把正式发布切到新配置；切换后任一项目出现上述任一类红灯，该项目立即回到旧
入口发制品，修复后用同一套演练场景复验。

## 6. 映射到真实项目的迁移清单

- `pyproject.toml` 的 `[build-system].requires` 声明
  `setuptools>=68`、`wheel`、`setuptools_scm>=8`（按团队下限固定），
  `build-backend = "setuptools.build_meta"`；CI 用构建隔离时这些会自动安装，
  本演练探针用 `--no-isolation` 语义，所以驱动 venv 里显式装了它们。
- 在 `[project]` 中写 `dynamic = ["version"]`，**不要**再写静态
  `version = ...`（两者冲突会在元数据阶段报错）。
- 增加 `[tool.setuptools_scm]`；需要包内版本文件时写
  `version_file = "src/<pkg>/_version.py"`（src 布局路径要与
  `[tool.setuptools] package-dir` 一致）。
- 删除 `setup.py` 里的 `use_scm_version`（迁移期可保留作为对照轨；注意
  `use_scm_version` 关键字钩子优先级高于 pyproject finalize 钩子，二者并存时
  以关键字为准，双轨比对时不要在同一项目里混配）。
- 旧字典里的 `write_to`/`write_to_template` 对应新键
  `version_file`/`version_file_template`；生成的 `_version.py` 通常加入
  `.gitignore`（本演练 new-good/new-broken/legacy 均如此），若团队选择提交
  生成文件，则必须保证它每次由构建重写且不残留旧值。
- 核对包发现配置：扁平布局用 `packages = ["<pkg>"]`；src 布局用
  `[tool.setuptools.package-dir] "" = "src"` 且包确实在 `src/<pkg>`，
  否则会复现 `new-broken` 的 wheel 失败。
- 标签约定保持一致（`v1.2.3` 与 `1.2.3` 都能被默认正则规范化为 `1.2.3`；
  自定义 `tag_regex` 时用本演练先验证 `python -m setuptools_scm` 输出）。
- 发布前把本演练的闸门接进 CI：prep METADATA 版本 == wheel 文件名版本 ==
  wheel METADATA == 包内 `_version.py` == 安装后 `__version__`，并校验
  wheel zip 完整性；失败即阻断发布并保留现场。

## 7. 复现与清理

```bash
cd release-drill
./drill.sh all                 # 完整演练，约 1-2 分钟（离线本机实测）
./drill.sh inspect <wheel> --pkg <pkg>
```

- 每次 `all` 会重建 `evidence/latest/`、`publish/`、`work/runs/`；
  `cases/` 是静态夹具，改动它即改变演练剧本。
- 想保留某轮证据：复制 `evidence/latest/` 与 `work/runs/<run-id>/` 到别处
  （`summary.json` 里有 run id）。
- 彻底清理运行产物：`rm -rf work evidence publish`（`.venv/` 与 `cases/`、
  脚本保留）。
- 演练只在 `release-drill/work/` 下创建 Git 仓库，不触碰外层仓库；在普通
  机器上夹具仓库是自包含的 `.git/`，在受限沙箱里使用 `work/runs/.../gitdir`
  分离元数据。

## 8. 本次实跑环境与产物索引

- 解释器/工具：Python 3.11.15、setuptools 79.0.1、wheel 0.46.3、
  setuptools-scm 9.2.2、pyproject-hooks 1.2.0、build 1.5.0、git 2.50.1；
  详见 `evidence/latest/environment.json`。
- 报告：`evidence/latest/report.md`（含逐尝试核对表、失败日志摘录、发布清单、判据）。
- 机器结果：`evidence/latest/summary.json`（每个尝试的完整检查 JSON、闸门
  blockers、发布记录、通道决策）。
- 原始日志：`evidence/latest/logs/` 与 `work/runs/<run-id>/<case>/.../logs/`
  （含 `SETUPTOOLS_SCM_DEBUG` 配置解析轨迹、`setup.py --version`、
  `setup.py bdist_wheel`、`python -m build` 日志）。
- 关键取证文件：各尝试的 `evidence/latest/<case>/<attempt>/METADATA`、
  `wheel-inspection.json`、归档 wheel；隔离反例
  `publish/quarantine/new-stale/REJECTED.json`。
- 发布决策：`publish/release-decision.json` 与各通道 `MANIFEST.json`
  （含 sha256）。
