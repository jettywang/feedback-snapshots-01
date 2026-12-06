# setuptools-scm 双机版本差异：实测接入说明（scm-parity-lab）

> 面向构建负责人：用**同一 Git 提交的两份本地 checkout**（模拟签发机 `machine-sign` 与开发者机 `machine-dev`），
> 对 **干净 / 未提交修改 / 恢复干净 / 只改构建时间** 四类对照，分别执行
> **默认配置** 与 **不含 local 版本段（`no-local-version`）** 配置，
> 实测并比对：SCM 推导状态、完整版本字符串、wheel 内 `METADATA`、以及打包内容哈希。
>
> 本目录所有数字均来自真实执行（脚本可一键复跑），不是文档推断。

- 终审运行锚点：种子提交 `2de79f1158f293fa23f3558af27a59928c363317`，附注标签 `v1.2.3`（两份 clone 同一 HEAD）
- 固定构建时间：`SOURCE_DATE_EPOCH=1796644800` → `2026-12-07T12:00:00Z`（日期段 `20261207`）；时间对照 `1735689600` → `2025-01-01T00:00:00Z`（`20250101`）
- 测量环境：macOS（darwin）、git `2.50.1 (Apple Git-155)`、Python `3.12.11`、setuptools `84.2.1`、wheel `0.46.3`；
  setuptools-scm 为工作区 monorepo 的**可编辑主线安装**（dist `setuptools-scm 0.0.1.dev2796+g00dbccc88`，核心包 `vcs-versioning 0.2.0.dev2796+pre.tag.g00dbccc88`，外层仓库基线 `00dbccc`）

---

## 1. 先给结论

**“同一 Git 提交”只锁定了 HEAD 这一个输入。** setuptools-scm 推导出的版本是下列输入的函数，
两台机器只要有一项不同，版本字符串就可能不同：

| 输入轴 | 具体内容 | 本次实测是否复现差异 |
|---|---|---|
| 提交与标签 | HEAD sha、是否正好落在标签上、距标签的 commit 数、标签正则/前缀、浅克隆 | 两份 checkout 同提交同标签 → 完全一致 |
| 工作树状态 | 已跟踪文件是否有暂存/未暂存修改（dirty）；**未跟踪文件默认不计 dirty** | ✅ clean `1.2.3` vs dirty `1.2.4.dev0+g…d…` |
| 版本配置 | `version_scheme`（公共/dev 部分）、`local_scheme`（`+` 之后段）、`tag.regex` | ✅ 默认 `+g…d…` vs `no-local-version` 剥掉 `+local` |
| 构建时间 | `SOURCE_DATE_EPOCH` / 当前 UTC，进入 `.dYYYYMMDD` 日期段与归档时间戳 | ✅ 同 dirty 内容换 epoch：`d20261207` ↔ `d20250101` |
| 工具与环境 | 安装的 setuptools-scm 版本、`SETUPTOOLS_SCM_PRETEND_VERSION*`、`SETUPTOOLS_SCM_OVERRIDES` | 工具版本影响 node 缩写宽度等字符串形态；覆盖变量会短路/改写推导 |
| 打包内容 | 实际进入 wheel/sdist 的文件（含未跟踪但被打包器复制的包内文件） | ✅ 版本同为 `1.2.3`，wheel 却多出 `local_extra.py` |

本次矩阵共 **30 个 cell**（2 台机器 × 15 个状态/配置组合），全部满足：

- 库管线推导版本 `probe.version` == 真实 wheel `METADATA` 的 `Version:`（30/30）；
- 用户入口 `python -m setuptools_scm` 输出与探针一致（30/30）；
- 两台机器在每一对相同状态/配置/时间下版本字符串**逐字符相同**、HEAD 相同（15/15 配对）。

因此：**只要输入一致，两台机器的结果必然一致；现实中的不一致一定来自上述某个输入轴没有对齐。**
本说明第 4–7 节用实测把每个轴讲透，第 7 节给出“版本字符串已经一致时，如何继续核对输入与打包内容”的操作清单。

### 构建负责人最该记住的三句话

1. **发布/签发只允许在“标签提交 + 干净已跟踪工作树 + 固定时间 + 固定工具版本”上构建**；dirty 树产出的是 `.devN+g…d…` 形态的非发布版本，且日期段不包含内容哈希。
2. **`local_scheme = "no-local-version"` 只去掉 `+` 之后的本地段，不去掉 `.devN`**；dirty 在标签提交上仍会被 `guess-next-dev` 推成下一个 dev 版本（实测 `1.2.3` → `1.2.4.dev0`）。要拿到 `1.2.3`，必须在 exact 标签干净树上构建。
3. **版本字符串相同不等于打包内容相同**：默认 dirty 后缀只含“提交 node + 构建日期”，两次不同的未提交改动可以产生完全相同的版本；必须再核对 `git diff` 哈希、`METADATA`、wheel `RECORD` 与文件清单。

---

## 2. 实验拓扑与复现方式

### 2.1 拓扑

```
scm-parity-lab/
├── lab.py                 # 编排器：建种子仓、双 clone、跑矩阵、构建 wheel、汇总判定
├── probe_scm.py           # 探针：走 Configuration→workdir→ScmVersion→format_version 管线，输出 JSON
├── build_wheel.py         # 用环境内 setuptools.build_meta 无隔离构建真实 wheel（产生真实 METADATA）
├── run.sh                 # 一键复跑（默认用 ../.venv；可用 LAB_PYTHON 覆盖）
├── configs/
│   ├── pyproject.default.toml   # 默认配置片段（[tool.setuptools_scm]，不设 local_scheme）
│   └── pyproject.no-local.toml  # 不含 local 段：local_scheme = "no-local-version"
└── results/               # 本次实测产物（matrix.json/md、cells/、wheels/、现场记录）
```

运行时仓库（不污染任务工作区自身的 git 仓）位于 `$TMPDIR/scm-parity-lab/runs/`：

```
seed-app/            # 演示包 demo-scm-parity，提交并打标签 v1.2.3
machine-sign/        # git clone 自 seed-app —— 模拟签发机/CI
machine-dev/         # git clone 自 seed-app —— 模拟开发者机器
```

演示包是一个最小 src 布局包：`pyproject.toml`（PEP 621，`dynamic = ["version"]`，
`[tool.setuptools_scm]` 基线不含 `local_scheme`）、`src/demo_pkg/__init__.py`、`src/demo_pkg/core.py`。

### 2.2 对照状态（每台 checkout 都完整走一遍）

| 状态 | 操作 | 目的 |
|---|---|---|
| `clean` | `git reset --hard HEAD` + `git clean -fdx`，标签提交原样 | 基线：应得到精确标签版本 |
| `dirty-v1` | 向**已跟踪** `src/demo_pkg/core.py` 追加固定标记 `LAB_DIRTY_MARKER="dirty-edit-v1"`（两台字节相同） | 未提交修改的影响 |
| `restored` | 再次 `reset --hard` + `clean` 还原 | 证明差异仅由工作树状态引起、可复现回到基线 |
| `time-dirty-old` | 重新施加同一 dirty-v1 内容，仅把 `SOURCE_DATE_EPOCH` 换成 2025-01-01 | 只改构建时间的对照（dirty 路径） |
| `time-clean-old` | 还原干净后，仅换旧 epoch | 只改构建时间的对照（exact 标签路径） |
| `time-dirty-main-again` | 同 dirty-v1 + 主 epoch 重跑 | 同参数可重复性（wheel 哈希应复现） |
| `content-diff-v2` | 施加**内容不同**的第二个 dirty 编辑（`dirty-edit-v2-different-content`），epoch 不变 | 同版本字符串、不同输入内容 |
| `untracked-only` | 干净树中新增仓库根的未跟踪文件 `local_scratch_not_tracked.py` | 未跟踪文件是否计入 dirty |
| `untracked-pkg` | 干净树中新增**包内**未跟踪模块 `src/demo_pkg/local_extra.py` | SCM 干净但打包内容可能变化 |

每个状态都跑两种配置：

- **default**：使用 checkout 内提交的 `pyproject.toml`（工具默认 `version_scheme="guess-next-dev"`、`local_scheme="node-and-date"`，由探针 JSON 的 `config` 字段实测确认）。
- **nolocal**：`local_scheme="no-local-version"`。矩阵中探针与 wheel 构建通过
  `SETUPTOOLS_SCM_OVERRIDES='{local_scheme = "no-local-version"}'` 注入同一 `Configuration` 字段
  （本主线工具支持的环境覆盖，优先级高于 pyproject）；同时用
  `python -m setuptools_scm -c configs/pyproject.no-local.toml` 走**真实配置文件**路径做 CLI 交叉验证，
  两条路径输出一致。对稳定版 setuptools-scm（8.x/9.x），标准做法就是把该键写进项目 `pyproject.toml`。

每个 cell 留存 7 个文件于 `results/cells/`：`*.probe.stdout.json`（SCM 状态+版本）、
`*.probe.stderr.log`、`*.build.log`（wheel 构建日志）、`*.METADATA.txt`（包内元数据原文）、
`*.cli.stdout.txt` / `*.cli.stderr.log`、`*.row.json`（汇总行）；wheel 副本在 `results/wheels/`。

### 2.3 复跑

```bash
cd scm-parity-lab
./run.sh                       # 使用 ../.venv/bin/python（含本仓库可编辑 setuptools-scm）
# 或指定任意装有 setuptools-scm + setuptools + wheel 的 Python：
LAB_PYTHON=/path/to/python ./run.sh
```

完整结构化结果在 `results/matrix.json`（`verdicts` 内含 16 个布尔判定、15 组跨机配对与专项证据对象，
布尔判定全部为 `true`），可读表格在 `results/matrix.md`；
人工核对命令实录见 `results/live-crosscheck.txt`，同版本异内容 wheel 解包对比见 `results/wheel-content-diff.txt`。

> 环境限制（如实说明）：本沙箱网络策略拒绝访问 PyPI（`pypi.org:443` 代理 403），
> 无法安装 `setuptools-scm==9.2.2` 做稳定版对照。因此主测量使用任务工作区自带的
> setuptools-scm 上游主线源码（真实可执行、真实构建）；下文涉及稳定版的格式对照均以同源逻辑与
> 仓库自带测试 `vcs-versioning/testing_vcs/test_version_schemes.py` 为据，并明确标注新版差异。

---

## 3. 实测总表（machine-dev；machine-sign 同格逐字符相同）

下表每个版本都同时等于该 cell 真实 wheel 的 `METADATA: Version` 与 CLI 输出
（完整 30 行与两台对照见 `results/matrix.md` / `results/matrix.json`）。
node 列是工具格式化后的输出（本主线裁到 10 字符，含 `g` 前缀）。

| 场景 | 配置 | dirty / exact | build time(UTC) | 推导出的完整版本 = METADATA Version | wheel sha256 前 10 | 已跟踪状态 |
|---|---|---|---|---|---|---|
| clean @v1.2.3 | default | F / T | 2026-12-07 12:00 | `1.2.3` | `035e26fc2d` | clean |
| clean @v1.2.3 | no-local | F / T | 2026-12-07 12:00 | `1.2.3` | `035e26fc2d` | clean |
| dirty-v1 | default | T / F | 2026-12-07 12:00 | `1.2.4.dev0+g2de79f115.d20261207` | `5fb53e0299` | `M src/demo_pkg/core.py` |
| dirty-v1 | no-local | T / F | 2026-12-07 12:00 | `1.2.4.dev0` | `e4e26c6f80` | `M src/demo_pkg/core.py` |
| restored | default | F / T | 2026-12-07 12:00 | `1.2.3` | `035e26fc2d` | clean |
| restored | no-local | F / T | 2026-12-07 12:00 | `1.2.3` | `035e26fc2d` | clean |
| time-dirty-old（同 dirty 内容） | default | T / F | 2025-01-01 00:00 | `1.2.4.dev0+g2de79f115.d20250101` | `239019fc21` | `M src/demo_pkg/core.py` |
| time-dirty-old | no-local | T / F | 2025-01-01 00:00 | `1.2.4.dev0` | `a62f23e4bf` | `M src/demo_pkg/core.py` |
| time-dirty-main-again（重复） | default | T / F | 2026-12-07 12:00 | `1.2.4.dev0+g2de79f115.d20261207` | `5fb53e0299` | `M src/demo_pkg/core.py` |
| time-clean-old（干净换时间） | default | F / T | 2025-01-01 00:00 | `1.2.3` | `cfa07f64cc` | clean |
| time-clean-old | no-local | F / T | 2025-01-01 00:00 | `1.2.3` | `cfa07f64cc` | clean |
| content-diff-v2（另一种改动） | default | T / F | 2026-12-07 12:00 | `1.2.4.dev0+g2de79f115.d20261207` | `1eb130f15f` | `M src/demo_pkg/core.py` |
| content-diff-v2 | no-local | T / F | 2026-12-07 12:00 | `1.2.4.dev0` | `6f9022e658` | `M src/demo_pkg/core.py` |
| untracked-only（根目录新文件） | default | F / T | 2026-12-07 12:00 | `1.2.3` | `035e26fc2d` | tracked clean；全量 status 有 `?? local_scratch_not_tracked.py` |
| untracked-pkg（包内新模块） | default | F / T | 2026-12-07 12:00 | `1.2.3` | `93609ade6c` | tracked clean；全量 status 有 `?? src/demo_pkg/local_extra.py` |

机器对照判定（`results/matrix.json -> verdicts`，全部 `true`）：

- `all_probe_equals_metadata = true`、`all_cli_equals_probe = true`：三处版本口径一致；
- `all_cross_machine_versions_equal = true`、`both_checkouts_same_commit = true`：相同输入下两台机器无差异；
- `restored_equals_clean_default/nolocal = true`：还原后精确回到 `1.2.3`，且 wheel 哈希回到 `035e26fc2d…`（与干净基线字节相同）；
- `dirty_epoch_changes_date_segment = true`、`dirty_repeat_equal_main = true`、`dirty_nolocal_epoch_invariant = true`、`clean_epoch_invariant_default/nolocal = true`；
- `content_v1_v2_same_version = true` 但 `content_v1_v2_different_diff_hash/core_hash/wheel_hash = true`：同版本、不同输入与产物；
- `untracked_package_module_packed_while_scm_clean`：`wheel_contains_local_extra = true`，wheel 的 `.py` 成员为
  `demo_pkg/__init__.py`、`demo_pkg/core.py`、`demo_pkg/local_extra.py`，而 `Version: 1.2.3`。

真实 `METADATA` 原文（dirty 默认 cell，`results/cells/machine-dev__dirty-v1__default__main.METADATA.txt`）：

```
Metadata-Version: 2.4
Name: demo-scm-parity
Version: 1.2.4.dev0+g2de79f115.d20261207
Summary: Two-checkout setuptools-scm parity experiment
Requires-Python: >=3.9
Description-Content-Type: text/markdown
...
```

---

## 4. 机制一：dirty 工作树为什么会改版本

### 4.1 版本字符串的解剖

以实测 dirty 默认版本为例：

```
1.2.4 .dev0 + g2de79f115 .d20261207
└─────── 公共 + dev 部分 ───────┘ └────── local 版本段（local_scheme=node-and-date）──────┘
        version_scheme=guess-next-dev              节点(HEAD)        构建日期(SOURCE_DATE_EPOCH/UTC)
```

拼接管线见 `vcs-versioning/src/vcs_versioning/_version_schemes/__init__.py:format_version`：
先跑 `version_scheme` 得到主版本，再跑 `local_scheme` 得到 `+` 后段，最后合并。

### 4.2 反直觉点：标签提交上的 dirty 会把 `1.2.3` 推成 `1.2.4.dev0`

`ScmVersion.exact` 的定义是 `distance == 0 and not dirty`
（`vcs-versioning/src/vcs_versioning/_scm_version.py` 中 `exact` 属性）。
我们的 dirty 编辑发生在标签提交本身之上：`git describe --tags --long --dirty` 给出
`v1.2.3-0-g2de79f115…-dirty`，即 distance=0、dirty=True，于是 `exact=False`。

默认 `guess-next-dev` 方案在非 exact 时调用 `guess_next_version`（把标签补丁号 +1）
并按 `{guessed}.dev{distance}` 格式化（`_version_schemes/_standard.py:33-37`）：

```python
def guess_next_dev_version(version: ScmVersion) -> str:
    if version.exact:
        return version.format_with("{tag}")      # 干净标签 -> 1.2.3
    else:
        return version.format_next_version(guess_next_version)  # dirty@tag -> 1.2.4.dev0
```

所以实测 dirty@v1.2.3 的主版本是 `1.2.4.dev0`（distance=0 时 dev 号为 0），
而不是很多人以为的 `1.2.3+dirty`。这不是本实验的特例：仓库自带方案测试用例
`vcs-versioning/testing_vcs/test_version_schemes.py:63-64` 明确断言同一形态：

```python
("dirty", "guess-next-dev", "node-and-date", "1.2.dev0+d20090213"),
("dirty", "guess-next-dev", "no-local-version", "1.2.dev0"),
```

（测试用固定 `SOURCE_DATE_EPOCH` 对应 `20090213`。）

### 4.3 local 段里的 node 与 date 从哪来

- 本工具默认 describe 命令是
  `git describe --dirty --tags --long --abbrev=40 --match '*[0-9]*'`
  （`vcs-versioning/src/vcs_versioning/_backends/_git.py:55-62`），
  解析出完整 40 位 node 后加 `g` 前缀；输出前 `_format_node_for_output` 统一裁到 10 字符
  （`vcs-versioning/src/vcs_versioning/_node_utils.py`），故实测为 `g2de79f115`。
  手工执行普通 `git describe --tags --long --dirty`（默认缩写）在同一 checkout 得到
  `v1.2.3-0-g2de79f1-dirty`（7 位）——**node 宽度随工具/配置而异，跨工具版本比对时不要按字符串长度判断提交**。
- 日期段由 `_format_local_with_time(..., time_format="%Y%m%d")` 生成
  （`vcs-versioning/src/vcs_versioning/_modify_version.py:48-56`），
  用的是 `ScmVersion.time`；`meta()` 在未显式传入时取 `_time_from_source_date_epoch(config.env.source_date_epoch)`
  （`_scm_version.py:409-412`），即 `SOURCE_DATE_EPOCH` 优先，否则当前 UTC。
- 注意区分两个日期：探针里 `node_date=2026-12-06` 是 **HEAD 提交的 UTC 日期**
  （本机时区 UTC+8，提交发生在本地 12-07 凌晨），而 `.d` 段用的是**构建时间** `2026-12-07`。

### 4.4 dirty 的判定边界：只看已跟踪文件

Git 后端的 dirty 探测是（`_backends/_git.py:170-176`）：

```python
def is_dirty(self) -> bool:
    return self.run_git(
        ["status", "--porcelain", "--untracked-files=no"],
    ).parse_success(parse=bool, default=False)
```

即：

- 已跟踪文件的修改（无论 `M`/`A`/`D`、暂存还是未暂存）→ dirty=True；
- **未跟踪文件（`??`）不参与 dirty 判定**，也不影响 `distance/node`。

实测 `untracked-only`  cell：`git status --porcelain=v1` 有 `?? local_scratch_not_tracked.py`，
但 setuptools-scm 状态 `dirty=False, exact=True`，版本仍是 `1.2.3`，wheel 哈希与干净基线相同
（该文件在仓库根、不在包内，也没被打进 wheel）。

> 这带来一个真实风险：**“SCM 说干净”只代表 Git 已跟踪内容与标签一致**。
> 第 7 节的 `untracked-pkg` 反例证明，包目录里的未跟踪 `.py` 仍可能被 setuptools 打包进 wheel。

### 4.5 映射回双机故障场景

| 机器 | 实际树状态 | 默认配置推导 | no-local 推导 |
|---|---|---|---|
| 签发机 `machine-sign` | 标签 `v1.2.3`、工作树干净 | `1.2.3` | `1.2.3` |
| 开发者机 `machine-dev` | 同一提交 `2de79f11…`，但 `src/demo_pkg/core.py` 有未提交修改 | `1.2.4.dev0+g2de79f115.d20261207` | `1.2.4.dev0` |

HEAD 完全相同（`both_checkouts_same_commit=true`），版本却不同——差异来自**工作树状态 + 配置**，
与“Git 提交不同”无关。开发者机器上常见的 dirty 来源：本地调试改动、生成器/代码格式化写回了已跟踪文件、
构建过程改写了受版本控制的文件、`git` 索引/文件模式变化等。

---

## 5. 机制二：本地版本方案（local_scheme）与工具版本

### 5.1 默认 `node-and-date` 与 `no-local-version` 的实测差

`no-local-version` 对应的实现就是返回空串（`_version_schemes/_standard.py:274-275`）：

```python
def get_no_local_node(version: ScmVersion) -> str:
    return ""
```

对照实测：

- 干净 exact 标签：默认方案的 local 段本来就是空（`_format_local_with_time` 在 `version.exact` 时
  走 `format_choice("", "+d…")` 的干净分支返回 `""`），所以**两种配置都得到 `1.2.3`，
  且同 epoch 下两个 wheel 字节相同（sha 均为 `035e26fc2d…`）**。
- dirty：默认得到 `1.2.4.dev0+g2de79f115.d20261207`；no-local 得到 `1.2.4.dev0`——
  **`+` 之后整段消失，但 `.dev0` 保留**，因为 `.dev0` 是 `version_scheme=guess-next-dev`
  对非 exact 状态的输出，不属于 local 段。
- dirty + 旧 epoch：默认变成 `…d20250101`；no-local 仍是 `1.2.4.dev0`
  （`dirty_nolocal_epoch_invariant=true`）。

### 5.2 项目应如何配置（标准接入，稳定版通用）

默认（推荐大多数发布项目：发布只在干净标签上做，local 段自然为空）：

```toml
# pyproject.toml
[build-system]
requires = ["setuptools>=64", "wheel", "setuptools-scm>=8"]
build-backend = "setuptools.build_meta"

[project]
name = "your-package"
dynamic = ["version"]
# ...

[tool.setuptools_scm]
# 不写 local_scheme 即使用工具默认 node-and-date；
# 干净标签发布时版本就是标签本身（如 1.2.3）。
```

某些制品策略不允许版本号带 `+local`（例如部分内部仓库、Docker 标签、严格 PEP 440 公共版本策略）：

```toml
[tool.setuptools_scm]
local_scheme = "no-local-version"
```

临时不改仓库配置做对照（本实验验证过的 CLI 路径）：

```bash
python -m setuptools_scm -r /path/to/checkout \
  -c /path/to/configs/pyproject.no-local.toml
# 干净标签 -> 1.2.3；dirty@tag -> 1.2.4.dev0
```

需要“dirty 时直接让构建失败”的发布门禁，本主线工具提供：

```toml
[tool.setuptools_scm]
local_scheme = "no-local-version-strict"   # dirty 即抛 DirtyWorkingTreeError
# 或链式列表：local_scheme = ["fail-on-uncommitted-changes", "node-and-date"]
```

实测（`results/live-crosscheck.txt` B 段）：dirty 树上用 `no-local-version-strict` 跑探针，
进程退出码 1，报错：

```
vcs_versioning._exceptions.DirtyWorkingTreeError: Working tree has uncommitted changes (SCM reports dirty).
```

不依赖新特性、对所有版本都可靠的门禁是在 CI/发布脚本里直接检查 Git 口径：

```bash
test -z "$(git status --porcelain --untracked-files=no)" \
  || { echo "refusing to build: tracked working tree is dirty"; exit 1; }
```

### 5.3 工具版本本身也是“两台机器版本不同”的来源

本次测量用的就是 setuptools-scm 仓库主线代码，实测已能看到版本间字符串形态差异的苗头：

- 本主线默认 node 输出为 `g` + **10 字符**（`g2de79f115`），且核心拆分为 `vcs-versioning`；
- 经典稳定版（8.x/9.x）的 `node-and-date` 输出 `+g<git 默认缩写>`（通常 7 位起）+ `.d<YYYYMMDD>`，
  拼接规则与本实验一致（同源代码），但宽度/默认行为可能随大版本变化；
- 若签发机装的是 `setuptools-scm==8.x`、开发者机是 `9.x` 或某个 dev 版，
  即使输入完全相同，后缀宽度、dev 推算、告警/默认值都可能不同。

接入要求：**两台机器（以及 CI 镜像）固定同一个 setuptools-scm 版本**——用 `uv.lock`/
`requirements.txt` 约束、构建镜像 digest 或 `pip install 'setuptools-scm==<pin>'`；
并把工具版本写进构建日志与发布记录：

```bash
python -c "import importlib.metadata as m; print('setuptools-scm', m.version('setuptools-scm'))"
```

排查时还要检查两类环境覆盖（会让“同一提交”的推导被改写或短路）：

- `SETUPTOOLS_SCM_PRETEND_VERSION` / `SETUPTOOLS_SCM_PRETEND_VERSION_FOR_<DIST>`：直接指定版本、跳过 SCM 发现；
- 本主线的 `SETUPTOOLS_SCM_OVERRIDES`（TOML，可覆盖任意 `Configuration` 字段，实验中用它切换 `local_scheme`）。

---

## 6. 机制三：SOURCE_DATE_EPOCH —— 何时必须固定时间

### 6.1 实测它影响什么、不影响什么

| 对照（同一 checkout、同一 dirty 内容） | `SOURCE_DATE_EPOCH` | 版本字符串 | wheel 内成员时间戳 |
|---|---|---|---|
| dirty-v1/default | `1796644800`（2026-12-07 12:00Z） | `1.2.4.dev0+g2de79f115.d20261207` | `2026-12-07 12:00:00` |
| time-dirty-old/default | `1735689600`（2025-01-01 00:00Z） | `1.2.4.dev0+g2de79f115.d20250101` | `2025-01-01 00:00:00` |
| dirty-v1/nolocal | 主 epoch | `1.2.4.dev0` | `2026-12-07 12:00:00` |
| time-dirty-old/nolocal | 旧 epoch | `1.2.4.dev0`（**不变**） | `2025-01-01 00:00:00` |
| clean/default | 主 epoch | `1.2.3` | `2026-12-07 12:00:00`，wheel sha `035e26fc2d…` |
| time-clean-old/default | 旧 epoch | `1.2.3`（**版本不变**） | `2025-01-01 00:00:00`，wheel sha `cfa07f64cc…` |

结论：

1. **版本字符串层面**：`SOURCE_DATE_EPOCH` 只影响把时间写进 local 段的方案
   （`node-and-date` 的 `.dYYYYMMDD`、`node-and-timestamp` 的 `.dYYYYMMDDHHMMSS`）以及
   `ScmVersion.time`；它**不影响** tag、distance、node(提交 sha)、dirty、分支，也不影响
   `no-local-version` 和 exact 干净标签的版本（`1.2.3` 与时间无关）。
2. **打包产物层面**：wheel（及 zip 归档）把每个成员的修改时间写成 `SOURCE_DATE_EPOCH`
   对应的 UTC 时间（wheel 0.46 实测如此）。所以即使版本号不变，换 epoch 也会让 wheel 字节不同
   （`035e26fc…` vs `cfa07f64…`）。这是可复现构建的一部分。
3. 未设置 `SOURCE_DATE_EPOCH` 时，日期取构建机当前 UTC——两台机器跨天、时区/时钟不同，
   dirty 构建的 `.d` 段就可能不同（注意日期按 UTC 切日，本地时区凌晨可能落在前一天 UTC，
   本实验探针里提交 `node_date=2026-12-06` 与构建日期 `20261207` 并存就是例子）。

### 6.2 什么时候应当固定时间

- **签发/发布构建：必须固定。** 标准做法是让时间来自被发布的提交，而不是构建机时钟：

  ```bash
  export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"   # 标签提交的 Unix 时间戳
  ```

  或由流水线注入统一的发布时间。配合“干净标签 checkout + 固定 setuptools-scm 版本”，
  版本字符串与 wheel 内容都可跨机器/跨重跑复现（本实验同参数两次 dirty 构建 wheel sha 均为
  `5fb53e0299…`；干净基线在多轮独立重跑中 wheel sha 始终是 `035e26fc2d…`）。
- **开发者日常 dirty/nightly 构建：** `.d` 段本质是“构建日期戳”，用来辅助溯源，
  跨天不同是预期行为；若需要确定性快照（如夜间产物归档），可在 CI 里固定 epoch，
  但要清楚它只固定日期标签。
- **不要用固定时间来保证内容一致或掩盖脏树**：epoch 不参与任何内容哈希；
  内容变化必须通过提交（改变 HEAD/node/distance）或发布前内容核对来反映（见第 7 节）。

---

## 7. 版本字符串一致时，如何再核对输入与打包内容

这是本次实验最直接回答构建负责人问题的部分：**版本号是压缩后的摘要，不是内容指纹。**
我们构造了两组“版本字符串完全一致、但输入/产物不同”的实测反例。

### 7.1 反例 A：同一提交、同一时间、两种不同的已跟踪改动

`dirty-v1` 与 `content-diff-v2`（都在 `machine-dev`、主 epoch、default 配置）：

| 核对项 | dirty-v1 | content-diff-v2 | 是否相同 |
|---|---|---|---|
| 推导版本 / METADATA Version | `1.2.4.dev0+g2de79f115.d20261207` | 同左 | ✅ 相同 |
| wheel 内 dist-info 目录名 | `demo_scm_parity-1.2.4.dev0+g2de79f115.d20261207.dist-info` | 同左 | ✅ 相同 |
| `git diff HEAD` 的 sha256 | `8e5670bfe4416485…` | `2355ee3dc51fe45a…` | ❌ 不同 |
| 工作区 `core.py` sha256 | `d43f23dd3f9c3baf…` | `02f41d7e3376e773…` | ❌ 不同 |
| wheel 文件 sha256 | `5fb53e0299e4dd97…` | `1eb130f15fb6c371…` | ❌ 不同 |
| wheel 内 `demo_pkg/core.py` | marker v1（167 字节） | marker v2（248 字节） | ❌ 不同 |

解包两个 wheel 后 `diff -r`（完整记录 `results/wheel-content-diff.txt`）只有两处差异：

```diff
Files .../v1/demo_pkg/core.py and .../v2/demo_pkg/core.py differ
Files .../...dist-info/RECORD and .../...dist-info/RECORD differ
--- RECORD ---
-demo_pkg/core.py,sha256=1D8j3T-cO68AQdxBzfR08Ll6N9n-v7TJ4AT7oX4wVMI,167
+demo_pkg/core.py,sha256=AvQdfjN253MEbtttwJkvfkkv4OH0htdw88i1UO2BsDE,248
```

而 `METADATA` 本身在两个 wheel 的 RECORD 中哈希相同（版本字段一致、其余元数据一致）。
**根因**：默认 dirty 后缀只拼接 `HEAD 的 node`（工作区改动不会改变 HEAD）与 `构建日期`，
没有任何工作区内容哈希；同一天（或同一 `SOURCE_DATE_EPOCH`）的任意 dirty 内容都会得到同一字符串。

### 7.2 反例 B：版本 `1.2.3`，但 wheel 里多了一个未跟踪模块

`untracked-pkg` cell：在干净标签树中新增 `src/demo_pkg/local_extra.py`（从不 `git add`）。

- setuptools-scm 状态：`dirty=False, exact=True`，CLI/probe/METADATA 全部 `1.2.3`；
  `git status --porcelain` 仅显示 `?? src/demo_pkg/local_extra.py`，`git diff HEAD` 为空（sha256=空串哈希 `e3b0c442…`）。
- 真实 wheel（`results/wheels/machine-dev__untracked-pkg__…-1.2.3-….whl`，sha `93609ade6c…`）
  的成员清单却包含：

```
137  demo_pkg/__init__.py
 66  demo_pkg/core.py
 96  demo_pkg/local_extra.py      # 未跟踪、不在 Git 中，但被 setuptools 包构建复制进 wheel
304  demo_scm_parity-1.2.3.dist-info/METADATA
Version: 1.2.3
```

对照干净 `1.2.3` wheel（sha `035e26fc2d…`）不含该模块。**“Git 干净 + 版本号相同”仍不能证明
“打包内容 == 标签内容”**——打包器按源码树收集包模块，未跟踪的包内文件可能随 wheel 流出。

### 7.3 双机/两次构建的标准核对清单（建议固化为发布前脚本）

在签发机与开发者机（或两次构建）上逐项留档；前 4 项对齐后再比产物：

1. **提交身份**
   ```bash
   git rev-parse HEAD                      # 两边必须是同一个完整 sha
   git tag --points-at HEAD                # 发布点应能看到目标标签
   git describe --tags --long --dirty      # 记录 distance/node/dirty
   git rev-parse --is-shallow-repository   # shallow 克隆可能让 distance 失真，发布克隆建议完整 fetch 标签
   ```
2. **工作树与输入内容**（setuptools-scm 口径 + 全量口径都要看）
   ```bash
   git status --porcelain=v1                          # 含 ?? 未跟踪全貌
   git status --porcelain=v1 --untracked-files=no      # setuptools-scm 的 dirty 判定口径
   git diff HEAD | sha256sum                           # 已跟踪改动的内容指纹（本实验用 diff sha256）
   git diff --stat HEAD
   sha256sum pyproject.toml                            # 配置文件本身也是被跟踪输入，两边须一致
   ```
   发布构建要求第 2 条的 tracked 口径为空，并审计包目录下是否存在未跟踪 `.py`/数据文件。
3. **构建环境与配置**
   ```bash
   echo "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-<unset>}"
   python -c "import importlib.metadata as m; print('setuptools-scm', m.version('setuptools-scm'))"
   python -m setuptools_scm -r "$PWD"                  # 用户口径版本
   python scm-parity-lab/probe_scm.py --root "$PWD"    # 完整 ScmVersion 状态 JSON（可归档）
   env | grep -E 'SETUPTOOLS_SCM|SOURCE_DATE_EPOCH'    # 排查 PRETEND_VERSION / OVERRIDES 覆盖
   ```
4. **METADATA 与文件名**
   ```bash
   for w in dist/*.whl; do
     echo "== $w"; unzip -p "$w" '*.dist-info/METADATA' | grep -E '^(Name|Version):'
   done
   ```
   `METADATA Version` 必须与第 3 步 CLI/probe 一致（本矩阵 30/30 一致；若不一致说明构建用了别的配置/覆盖）。
5. **打包内容比对（版本字符串一致时的决定性步骤）**
   ```bash
   rm -rf /tmp/a /tmp/b; mkdir -p /tmp/a /tmp/b
   unzip -q wheel-A.whl -d /tmp/a; unzip -q wheel-B.whl -d /tmp/b
   diff -rq /tmp/a /tmp/b                                  # 找出所有内容差异文件
   diff -u /tmp/a/*.dist-info/RECORD /tmp/b/*.dist-info/RECORD
   # 或直接比对 RECORD 中每个文件的 sha256/大小：
   cat /tmp/a/*.dist-info/RECORD | sort > /tmp/record.a; cat /tmp/b/*.dist-info/RECORD | sort > /tmp/record.b
   diff -u /tmp/record.a /tmp/record.b
   unzip -l wheel.whl | grep -E 'local|scratch|test|secret'   # 查意外文件
   ```
   本实验的两组反例分别由 `results/wheel-content-diff.txt`（已跟踪异内容）和
   `results/live-crosscheck.txt` D 段（未跟踪包内模块）给出了真实输出。
6. **可复现性抽验**：固定 `SOURCE_DATE_EPOCH` 与工具版本后重跑一次，比对 `sha256sum dist/*.whl`；
   本实验同参数重复 cell 的 wheel 哈希复现（`5fb53e0299…`），干净基线跨多轮重跑复现（`035e26fc2d…`）。

---

## 8. 落地建议：签发机与开发者机的分工

**签发/签名机（发布流水线）——目标是“可重复的发布版本”**

1. 使用专用检出目录，克隆发布标签对应提交并保证标签完整：
   `git clone --tags <repo> && git -C <co> checkout v1.2.3`（CI 浅克隆需 `git fetch --tags --unshallow` 或按需加深）。
2. 构建前强制净化并门禁：
   ```bash
   git reset --hard HEAD && git clean -fdx
   test -z "$(git status --porcelain --untracked-files=no)"
   ```
   并增加包内未跟踪文件审计（见 7.3 第 2、5 步），防止“干净但夹带”。
3. 固定时间：`export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"`（或流水线统一发布时间）。
4. 固定工具链：用 `uv sync --locked`/lockfile 或 pip 约束固定 `setuptools-scm` 与 setuptools/wheel；
   构建日志记录 `setuptools-scm` 版本、Python、git 版本、`SOURCE_DATE_EPOCH`、pyproject 哈希。
5. 构建后、签名前留档并核对：`python -m setuptools_scm` 应为 `1.2.3`（精确标签）；
   解包核对 `METADATA Version`、`RECORD`、wheel sha256；把 probe JSON 与 wheel 哈希附到发布记录。
6. 配置上保持仓库内 `[tool.setuptools_scm]` 单一事实源；如组织策略要求公共版本，可显式
   `local_scheme = "no-local-version"`，但发布门禁仍以“干净标签”为准（否则会得到 `1.2.4.dev0` 而非 `1.2.3`）。

**开发者机——目标是“可溯源的开发版本”**

- 接受 dirty/提交后构建产生 `X.Y.Z.devN+g<sha>[.d<date>]`，并明确这类 wheel **不进入签发通道**；
- 要在本地验证“发布版本”，用干净 worktree：`git worktree add ../pkg-release v1.2.3` 后在其中构建，
  或先提交/`git stash` 已跟踪改动；
- 不要在本地修改未提交的 `pyproject.toml` 来切换方案——配置改动本身是已跟踪输入，会同时制造 dirty 与配置漂移；
  临时对照用 CLI `-c` 或环境覆盖；
- 遇到“两台机器版本不同”，按第 7.3 清单逐项比对；优先怀疑顺序：
  ① 某台树 dirty（含构建写回已跟踪文件）→ ② `SOURCE_DATE_EPOCH`/构建日期与时区 →
  ③ `local_scheme`/`version_scheme`/tag 配置或 setuptools-scm 版本不一致 →
  ④ 实际 HEAD/标签/浅克隆不同 → ⑤ `PRETEND_VERSION`/`OVERRIDES` 等环境覆盖。

**排障开关**：`SETUPTOOLS_SCM_DEBUG=1` 可输出配置发现、describe 解析与方案调用日志；
本实验的 `probe_scm.py` 把最终 `ScmVersion`（tag/distance/node/dirty/branch/node_date/time/exact）
与解析后的 `config` 一并输出 JSON，适合直接贴进工单或归档。

---

## 9. 产物与源码索引

- 实验代码：`scm-parity-lab/lab.py`（矩阵编排+自动判定）、`scm-parity-lab/probe_scm.py`（SCM 状态探针）、
  `scm-parity-lab/build_wheel.py`（真实 wheel 构建驱动）、`scm-parity-lab/run.sh`（一键复跑）、
  `scm-parity-lab/configs/pyproject.default.toml`、`scm-parity-lab/configs/pyproject.no-local.toml`。
- 实验数据：`scm-parity-lab/results/matrix.md`（30 行可读表+判定）、
  `scm-parity-lab/results/matrix.json`（全量行与 `verdicts` 判定）、
  `scm-parity-lab/results/cells/`（每 cell 的探针 JSON/METADATA/CLI/日志/行 JSON，共 210 个文件）、
  `scm-parity-lab/results/wheels/`（30 个 wheel 副本）、
  `scm-parity-lab/results/live-crosscheck.txt`（人工核对命令实录，含 strict 门禁报错）、
  `scm-parity-lab/results/wheel-content-diff.txt`（同版本异内容 wheel 解包 diff）、
  `scm-parity-lab/run-console.log`（终审运行控制台）。
- 机制对应的本仓库源码（工作区根下）：
  - 默认值：`vcs-versioning/src/vcs_versioning/_config.py:88`（`guess-next-dev` / `node-and-date`）
  - 版本方案：`vcs-versioning/src/vcs_versioning/_version_schemes/_standard.py:33`（`guess_next_dev_version`）、
    `:248`（`fail-on-uncommitted-changes`）、`:262`（`node-and-date`）、`:274`（`no-local-version`）、`:278`（`no-local-version-strict`）
  - local 时间段拼接：`vcs-versioning/src/vcs_versioning/_modify_version.py:48`
  - `exact` 与时间注入：`vcs-versioning/src/vcs_versioning/_scm_version.py`（`exact` 属性、`meta()` 内 `SOURCE_DATE_EPOCH` 兜底）
  - Git dirty/describe/node：`vcs-versioning/src/vcs_versioning/_backends/_git.py:55`、`:170`、`:395`
  - `SOURCE_DATE_EPOCH` 解析：`vcs-versioning/src/vcs_versioning/_environment.py:214`
  - 方案预期测试：`vcs-versioning/testing_vcs/test_version_schemes.py:63`

## 10. 复现实验的最小命令清单（速查）

```bash
# 以下命令均在任务工作区根目录（含 scm-parity-lab/ 与 .venv/）执行

# 1) 一键跑完整个矩阵（建仓/双 checkout/四状态/双配置/构建 METADATA/判定）
./scm-parity-lab/run.sh

# 2) 只看结论表与判定
sed -n '1,220p' scm-parity-lab/results/matrix.md
.venv/bin/python - <<'PY'
import json
m = json.load(open('scm-parity-lab/results/matrix.json'))
bools = {k: v for k, v in m['verdicts'].items() if isinstance(v, bool)}
print('boolean verdicts:', len(bools), '| all true:', all(bools.values()))
for k, v in bools.items():
    if not v:
        print('FAIL', k)
PY

# 3) 在任意真实项目里单独探查 SCM 状态与版本（输出 JSON）
.venv/bin/python scm-parity-lab/probe_scm.py --root /path/to/your-checkout
SOURCE_DATE_EPOCH=1796644800 .venv/bin/python scm-parity-lab/probe_scm.py --root /path/to/your-checkout
```
