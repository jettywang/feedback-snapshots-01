# setuptools-scm 双生包同标签链路取证报告

- 日期：2026-12-07（实验执行于 2026-12-06 UTC）
- 任务：一个 Git 仓内两个 Python 子包共享版本标签，但实际装入 sdist 的文件不同；用 setuptools-scm 的**真实版本推导**与**文件查找入口**排查整条链路，并从已解包 sdist 重做一次。
- 结论速览：两个子包在同一 Git 根、同一标签 `v1.0.0`（提交 `fd30360`）下，版本推导都得到 `1.0.0`；但各自 sdist 只含自己子目录下的 7 个受管源文件 + egg-info 元数据，同名 `common.py` 的归档字节哈希互不相同；被 `.gitattributes` 标记 `export-ignore` 的已跟踪对照文件在 finder 与 tar 中均被排除；解包后的 sdist 在**没有 `.git`** 的情况下仍能独立推出 `1.0.0` 并重建出成员集合一致、载荷字节全同的二代 sdist。`48/48` 项自动断言全部通过（见 `scm-chain-evidence/results/07-claim-verification.txt`）。

---

## 1. 工具与对象（全部为本地真实组件，未使用网络）

| 角色 | 实际组件 | 位置/版本 |
| --- | --- | --- |
| 排查仪器 | setuptools-scm（可编辑安装，即工作区自带源码基线） | dist `0.0.1.dev2796+g00dbccc88`，模块 `setuptools-scm/src/setuptools_scm/__init__.py`，工作区 Git 基线提交 `00dbccc` |
| 核心版本/文件引擎 | vcs-versioning（同仓可编辑安装） | dist `0.2.0.dev2796+pre.tag.g00dbccc88`，`vcs-versioning/src/vcs_versioning/` |
| 打包后端 | setuptools | `84.2.1`（工作区 `.venv`，Python 3.12.11） |
| Git | Apple Git | `2.50.1` |
| 对照仓（被排查对象） | 本次新建本地仓 | 运行目录 `$TMPDIR/scm-chain-58592/repo`（真实路径 `/private/tmp/claude-501/scm-chain-58592/repo`）；工作区留存副本 `scm-chain-evidence/repo/` 与可校验包 `scm-chain-evidence/fixture-repo.bundle` |

说明：工作区本身是 pypa/setuptools-scm 的源码检出（其自身仓没有任何 tag），它在这里充当“仪器”；被排查的“一个 Git 仓 + 两个子包”是按任务要求在临时目录新建的独立对照仓，二者不是同一个仓。

实际注册的关键入口（`importlib.metadata` 实测，清单见 `scm-chain-evidence/results/04-instrument-and-entrypoints.txt`）：

- `setuptools.file_finders`：`setuptools_scm -> setuptools_scm._integration.file_finders:find_files`（注册于 `setuptools-scm/pyproject.toml:100`）。
- `setuptools.finalize_distribution_options`：`setuptools_scm -> setuptools_scm._integration.setuptools:infer_version`（`setuptools-scm/pyproject.toml:103`）。
- `distutils.setup_keywords`：`use_scm_version -> setuptools_scm._integration.setuptools:version_keyword`。
- `setuptools_scm.files_command`：`.git -> vcs_versioning._file_finders._git:git_find_files`（`vcs-versioning/pyproject.toml:66`）。
- `vcs_versioning.discover_workdir`：`hg-git`(真实 VCS 探测)、`archival`、`pkginfo`、`egg-info`（sdist 元数据回退）。

## 2. 对照仓设计（三个对照点齐备）

```
repo/                                  # Git 根，分支 main，标签 v1.0.0 -> fd30360
├── .gitattributes                     # 仅一条规则：alpha/alpha_local_note.txt export-ignore
├── README.md                          # 仓根文档（仓根文件，不在任何子包构建根内）
├── ROOT_SHARED_NOTES.md               # 仓根跟踪文件（对照“仓根文件是否泄漏进子包”）
├── alpha/                             # 子包 A（构建根）
│   ├── pyproject.toml                 # name=alpha-chain-demo, dynamic=["version"], [tool.setuptools_scm] root=".."
│   ├── setup.py                       # 最小 setup()，由 venv 的 setuptools 84 + 真实钩子构建
│   ├── README.md
│   ├── alpha_local_note.txt           # ★ 已跟踪但 export-ignore 的对照文件（标记 ALPHA_EXPORT_IGNORE_CONTROL_0001）
│   ├── UNTRACKED_SCRATCH.txt          # 提交后新建、始终未跟踪（对照“只列受管文件”）
│   └── src/alpha_chain/
│       ├── __init__.py
│       ├── common.py                  # ★ 与 beta 同名 common.py，内容哈希不同
│       └── data/{alpha_data.txt, alpha_blob.bin}
└── beta/                              # 子包 B（构建根），结构镜像
    ├── pyproject.toml                 # name=beta-chain-demo, root=".."
    ├── setup.py
    ├── README.md
    └── src/beta_chain/
        ├── __init__.py
        ├── common.py                  # ★ 同名不同字节（标记 BETA_COMMON_PAYLOAD_BYTES_0002）
        └── data/{beta_data.txt, beta_blob.bin}
```

源码提交核对（`scm-chain-evidence/results/01-git-facts.txt`）：

- 唯一发布提交 `fd303603415c5f679fee0969fea7ac4875134e33`，`HEAD -> main, tag: v1.0.0`；`v1.0.0` 为轻量标签，直接指向该提交。
- `git status` 仅有预期的未跟踪项：`alpha/UNTRACKED_SCRATCH.txt` 与两次构建生成的 `*/src/*_chain_demo.egg-info/`（构建产物，不进入 Git 清单）。
- `git check-attr export-ignore -- alpha/alpha_local_note.txt` => `export-ignore: set`；两个 `common.py` 与 `.gitattributes` 均为 `unspecified`。

## 3. 链路一：同一 Git 根下版本怎么算

### 3.1 Git 层事实：任何子目录 cwd 都收敛到同一根、同一 describe

在仓根、`alpha/`、`beta/`、甚至 `alpha/src/alpha_chain/`、`beta/src/beta_chain/` 五个 cwd 下分别执行（完整输出 `results/02-git-describe-per-root.txt`）：

- `git rev-parse --show-toplevel` 全部 => `/private/tmp/claude-501/scm-chain-58592/repo`；
- `git rev-parse HEAD` 全部 => `fd30360…`；
- setuptools-scm 实际使用的 describe 命令 `git describe --dirty --tags --long --abbrev=40 --match '*[0-9]*'` 全部 => `v1.0.0-0-gfd303603415c5f679fee0969fea7ac4875134e33`。

即：标签是**仓级**对象，与从哪个子目录调用无关；`-0-` 表示 HEAD 正好落在标签上、距离为 0、工作区干净。

### 3.2 setuptools-scm 实际推导：构建根锚定到共享 Git 根

两个子包的 `pyproject.toml` 都写了 `[tool.setuptools_scm] root = ".."`（与仪器仓自身 `setuptools-scm/pyproject.toml:116` 的单包配置同构）。探针按 setuptools 钩子的同一配置路径构造 `Configuration`（`scripts/probe_chain.py`，结果 `results/probe-alpha.json`、`probe-beta.json`），实测解析结果两包对称：

| 字段 | alpha | beta |
| --- | --- | --- |
| `root` 配置值 | `..` | `..` |
| `relative_to` | `pyproject.toml` | `pyproject.toml` |
| `scm_probe_root`（SCM 探测起点） | `…/repo`（共享 Git 根） | `…/repo`（共享 Git 根） |
| `project_dir`（pyproject 所在构建根） | `…/repo/alpha` | `…/repo/beta` |
| `project_path` | `alpha` | `beta` |
| 发现的 workdir | `vcs_versioning._backends._git.GitWorkdir`，`path=…/repo`，`project_root=…/repo/alpha` | 同构（`…/repo/beta`） |
| ScmVersion | tag=`1.0.0`, distance=0, node=`gfd30360…`, dirty=false, branch=main | 完全相同 |
| 格式化版本 | **`1.0.0`** | **`1.0.0`** |

真实入口的端到端结果一致：

- `python -m setuptools_scm`（`setuptools_scm/__main__.py` 转发到 `vcs_versioning._cli:main`）在仓根、`alpha/`、`beta/` 分别输出 `1.0.0`（`logs/cli-version-*.out`）；
- 已安装的控制台脚本 `.venv/bin/setuptools-scm` 在 alpha 下也输出 `1.0.0`（`logs/cli-console-alpha.out`）；
- 真实构建中 `setup.py --version` 与 `setup.py sdist` 均得到 `1.0.0`，成品名分别为 `alpha_chain_demo-1.0.0.tar.gz`、`beta_chain_demo-1.0.0.tar.gz`，tar 内 `PKG-INFO` 为 `Version: 1.0.0`。

一个关键的反证（说明“同版本”不是无条件魔法）：在子包目录里直接调用默认 `setuptools_scm.get_version()`（`root="."`、`search_parent_directories=False` 为默认，见 `vcs-versioning/src/vcs_versioning/_config.py:351`）会抛 `LookupError`，但错误信息明确指出“父目录中找到仓库 `…/repo`”并给出四种修法（`relative_to`、`search_parent_directories=true`、切到仓根、显式 `root`）。本对照仓用显式 `root=".."` 把**版本推导根**锚到共享 Git 根；而文件清单的裁剪则由 workdir 的 `project_root`（各自子目录）完成——版本根与文件根是两个不同的锚点。

## 4. 链路二：哪些路径被 Git / finder 纳入清单

### 4.1 三种“清单”对照（全仓视角）

`results/git-ls-files-all.txt`（`git ls-files`，18 个文件）与 `results/git-archive-head-list.txt`（`git archive HEAD | tar -t`，25 行 = 17 个文件 + 8 个目录条目）的差异只有两类：

1. 文件级差异恰好是对照文件 `alpha/alpha_local_note.txt`：`git ls-files` **包含**（第 5 行），`git archive` **排除**（`export-ignore` 生效）；
2. 其余差异是 `git archive` 额外列出的目录条目（`alpha/`、`alpha/src/…/data/` 等）。

未跟踪的 `alpha/UNTRACKED_SCRATCH.txt` 不出现在任何清单中。

### 4.2 实际文件查找入口的行为（本基线代码，非旧版经验）

本基线（`00dbccc`，含 #1435/PR #1581 的 export-subst/export-ignore 工作）的 Git finder **已经显式 honoring `export-ignore`**，底层命令是（`vcs-versioning/src/vcs_versioning/_file_finders/_git.py:102`）：

```
git ls-files -z -s -- . :(exclude,attr:export-ignore)
```

并对目录级 `export-ignore` 用 `git check-attr --stdin` 补查（`_git.py:118` `_export_ignored_dirs`），再经 `scm_find_files()` 按传入根目录做工作树遍历与 realpath 交集裁剪。

实测三条调用路径结果完全一致（`results/probe-alpha.json` / `probe-beta.json`）：

| 调用方式 | alpha 结果（相对构建根，7 项） | beta 结果（7 项） |
| --- | --- | --- |
| 注册 EP `setuptools_scm._integration.file_finders:find_files("")`（setuptools `walk_revctrl('')` 的真实调用形式，`setuptools/command/sdist.py:20`） | `README.md, pyproject.toml, setup.py, src/alpha_chain/__init__.py, src/alpha_chain/common.py, src/alpha_chain/data/alpha_blob.bin, src/alpha_chain/data/alpha_data.txt` | 镜像 7 项（`beta_chain`） |
| `setuptools.command.sdist.walk_revctrl()`（cwd=子包） | 同上 | 同上 |
| 底层 `vcs_versioning._file_finders._git.git_find_files(<子包绝对路径>)` | 同上（绝对路径形式） | 同上 |

两个清单都**不含** `alpha_local_note.txt`，也不含未跟踪 scratch、仓根 `README.md`/`ROOT_SHARED_NOTES.md`/`.gitattributes`。EP 直调时按预期发出 `DeprecationWarning`：`setuptools.file_finders` 入口已弃用，配置了 `[tool.setuptools_scm]` 的项目改走 workdir API（`setuptools-scm/src/setuptools_scm/_integration/file_finders.py:35`）。

**同一入口指向 Git 根时的“全仓视图”**：`git_find_files(<repo 根>)` 返回 17 个绝对路径 = 18 个受管文件减去 export-ignore 对照，**同时包含 alpha 与 beta 两包的全部文件以及仓根文件**（探针 JSON `backend_git_find_files_repo_root`）。这正是本任务最需要警惕的边界：版本推导共享一个 Git 根，但文件证据必须按**构建根（project_root）**裁剪；谁把 finder 的仓级结果或“同版本”当成某一包的文件清单，谁就会把另一包的文件错误纳入。

### 4.3 真实 sdist 构建走的是 workdir API，而非旧 EP 链

两个包都配置了 `[tool.setuptools_scm]`，构建时 `infer_version` 钩子注册 `ScmEggInfoMixin`（`setuptools-scm/src/setuptools_scm/_integration/setuptools.py:309`）。`egg_info` 阶段 `ScmEggInfoMixin.find_sources()` 用 `_get_tracked_files()` → `GitWorkdir.list_tracked_files(workdir.project_root)`（`vcs-versioning/src/vcs_versioning/_backends/_git.py:330`，同样走 export-ignore 过滤 + 按 project_root 裁剪）取得清单，**不再调用 `walk_revctrl()`**（`setuptools-scm/src/setuptools_scm/_integration/egg_info.py:155`）。构建日志（`logs/build-alpha.log`、`logs/build-beta.log`）中实际 copy 的源文件与第 4.2 节的 7 项清单逐字一致，随后 graft `src/<dist>.egg-info/`（含 `SOURCES.txt`、`PKG-INFO`、`scm_version.json`、`scm_file_list.json` 等）。

## 5. 链路三：逐包 tar 里的实际字节

成品（gz 流 sha256 见 `results/05-tar-sha256.txt`；成员清单 `results/tar-alpha-list.txt`、`tar-beta-list.txt`；解包后逐文件 sha256 见 `results/sha256-unpack-alpha.txt`、`sha256-unpack-beta.txt`）：

- `scm-chain-evidence/dist/alpha/alpha_chain_demo-1.0.0.tar.gz`（tar 内 15 个文件成员）
- `scm-chain-evidence/dist/beta/beta_chain_demo-1.0.0.tar.gz`（15 个文件成员）

### 5.1 归档字节与 Git 提交字节逐哈希相等

| 成员 | tar 内 sha256 | `git show HEAD:<path>` blob sha256 | 一致 |
| --- | --- | --- | --- |
| alpha `src/alpha_chain/common.py` | `a6ecf98bdeaeaecb8930b9687cc258ae4b0d55ec9b084bb317d26f319f183988` | 同左 | ✅ |
| beta `src/beta_chain/common.py` | `bab3c9a14968b22f0f0bbb2eb2f7b8d1790e483a1c7617ab34b17b5faca9b068` | 同左 | ✅ |
| alpha `data/alpha_blob.bin` | `7bca23191a37101b3b1865ad535dd1b4dede196984d8dec62410d0d00c460c10` | 同左 | ✅ |
| beta `data/beta_blob.bin` | `808b85b72349cd560a040957ccd057d60b5b8288265193fd6f6296c22c640749` | 同左 | ✅ |

两个**同名** `common.py` 在各自 tar 中的哈希不同（`a6ecf98b…` vs `bab3c9a1…`）；连同名的 `__init__.py` 哈希也不同（alpha `0b298c98…`、beta `7d36fa5b…`）。

### 5.2 标记跨包隔离扫描（直接扫 tar 全部成员字节）

| 标记串 | alpha 原包 | beta 原包 | alpha 重做包 | beta 重做包 |
| --- | --- | --- | --- | --- |
| `ALPHA_COMMON_PAYLOAD_BYTES_0001` | 有（1 个成员） | **无** | 有 | **无** |
| `BETA_COMMON_PAYLOAD_BYTES_0002` | **无** | 有（1 个成员） | **无** | 有 |
| `ALPHA_EXPORT_IGNORE_CONTROL_0001`（对照文件） | **无** | **无** | **无** | **无** |
| `ROOT_SHARED_NOTES_MARKER`（仓根文件） | **无** | **无** | — | — |
| `UNTRACKED_SCRATCH_MARKER`（未跟踪文件） | **无** | **无** | — | — |

即：export-ignore 对照文件**确实没有进入任何一个 tar**；仓根与未跟踪文件同样未泄漏。

### 5.3 归档自带的 SCM 元数据（两包同版本的“书证”）

每个 tar 的 `src/<dist>.egg-info/` 内都有：

- `PKG-INFO`（与 tar 顶层 `PKG-INFO` 字节相同）：`Name: alpha-chain-demo` / `Name: beta-chain-demo`，均 `Version: 1.0.0`，正文是各自 README 的独有字节。
- `scm_version.json`：两包内容**逐字节相同**（sha256 均为 `9af3719e…`）：
  ```json
  { "tag": "1.0.0", "distance": 0, "node": "gfd303603415c5f679fee0969fea7ac4875134e33",
    "dirty": false, "branch": "main", "node_date": "2026-12-06" }
  ```
  这说明两份包的版本推导确实命中同一标签/提交；但它只证明“版本同源”，不证明文件同集。
- `scm_file_list.json`：两包各自记录 7 个 CWD 相对受管文件（alpha 哈希 `20dfcdc4…`、beta `c1af3954…`，内容不同），与 finder 结果一致。
- `SOURCES.txt`：13 行 = 7 个源文件 + 6 个 egg-info 元数据；不含 export-ignore 对照。
- tar 顶层还有一个 38 字节的生成文件 `setup.cfg`（内容固定为 `[egg_info]\ntag_build = \ntag_date = 0\n`，两包哈希均为 `1c473cba…`），由 setuptools `sdist.make_release_tree()` 调 `egg_info.save_version_info()` 写入发布树（`setuptools/command/sdist.py:179-190`），不是源仓文件。

## 6. 链路四：从已解包 sdist 重做一次

把两个原包分别解包到 `unpack/alpha/alpha_chain_demo-1.0.0/`、`unpack/beta/beta_chain_demo-1.0.0/`（即证据包内 `unpack/`）。先验证这两个目录及其父链上**没有任何 Git 仓**：`git rev-parse --show-toplevel` 在两处均报 `fatal: not a git repository (or any of the parent directories): .git`（对照仓 `repo/` 是 `unpack/` 的旁支，不是祖先）。

在无 `.git` 的解包根中：

1. `python -m setuptools_scm` 直接输出 **`1.0.0`**（`logs/cli-redo-alpha.out`、`logs/cli-redo-beta.out`）。
2. 探针（`results/probe-redo-alpha.json`、`probe-redo-beta.json`）显示版本发现走回退：`hook_workdir.class = vcs_versioning._fallback_workdir.PkgInfoWorkdir`，由 tar 内 `PKG-INFO` 的 `Version: 1.0.0` 提供版本；`get_version()` 默认路径同样得到 `1.0.0`。`PkgInfoWorkdir.get_scm_version()` 以 `meta(version_str, preformatted=True, …)` 返回（`vcs-versioning/src/vcs_versioning/_fallback_workdir.py:173-177`），因此 egg-info mixin 的 `_write_scm_metadata()` 按设计**不用较弱的 PKG-INFO 记录覆盖**原有的 `scm_version.json`（`egg_info.py:206-209` 的 `not scm_version.preformatted` 条件）——重做 tar 里那份带完整 node 的 `scm_version.json` 与原包逐字节相同。
3. 在解包目录里再次执行 `setup.py sdist --dist-dir rebuild-dist/<pkg>`，两包均退出 0，产出同名 `alpha_chain_demo-1.0.0.tar.gz` / `beta_chain_demo-1.0.0.tar.gz`（`logs/rebuild-alpha.log`、`logs/rebuild-beta.log`；成品在 `scm-chain-evidence/rebuild-dist/`）。

逐成员字节比对（`scripts/compare_redo.py`，结果 `results/06-redo-comparison.txt` / `.json`）：

| 包 | 原包文件成员 | 重做包文件成员 | 仅原包有 | 仅重做有 | 字节相同成员 | 唯一差异成员 |
| --- | --- | --- | --- | --- | --- | --- |
| alpha | 15 | 15 | 无 | 无 | 14 | `egg-info/SOURCES.txt`（13 行→14 行，新增 `setup.cfg`） |
| beta | 15 | 15 | 无 | 无 | 14 | `egg-info/SOURCES.txt`（同上，新增 `setup.cfg`） |

差异原因可解释且无载荷影响：第一代 sdist 生成并装入了顶层 `setup.cfg`（egg_info 标签记录）；解包后它成为重做源树中的真实文件，二代清单/默认枚举把它收进 `SOURCES.txt`，而 `make_release_tree` 又把同一确定性内容重写进 tar，故 `setup.cfg` 成员本身哈希不变。所有 Python 源码、数据字节、`pyproject.toml`、`setup.py`、README、`PKG-INFO`、`scm_version.json`、`scm_file_list.json` 在原包与重做包之间**逐字节一致**；重做包的标记隔离扫描同样通过（alpha 重做包无 beta 标记与对照标记，反之亦然）。

## 7. 证据独立性裁定（本报告的核心结论）

| 待证命题 | 可由**该包自己的归档**独立确认的来源 | 必须借助归档外（Git/工具）的来源 | 不能作为证据的来源 |
| --- | --- | --- | --- |
| alpha 版本是 `1.0.0` | alpha tar 顶层/egg-info 两份 `PKG-INFO: Version: 1.0.0`；tar 内 `scm_version.json`；解包后无 `.git` 仍可 CLI/重建复现 | 标签 `v1.0.0` 与提交 `fd30360` 的拓扑（Git） | beta tar（版本虽相同，但是另一个包的归档） |
| beta 版本是 `1.0.0` | beta 自己的 `PKG-INFO` / `scm_version.json` / 重做结果 | 同上 | alpha tar |
| 两包“共享版本标签/同一提交” | 两份 tar 内 `scm_version.json` 字节相同（同 node `gfd30360…`）构成归档级互证 | `git tag`/`git describe`/`git log` 才是标签存在的原始证据 | 仅凭版本字符串相同就推断文件同源/同集 |
| alpha `common.py` 的实际字节 | alpha tar 成员 sha256 `a6ecf98b…`（可直接从 tar 解出核验） | 与 `git show HEAD:alpha/…` 哈希相等，完成归档↔提交对账 | beta 的 `common.py`（`bab3c9a1…`，同名异字节）；beta tar 中不含 alpha 该成员 |
| beta `common.py` 的实际字节 | beta tar 成员 sha256 `bab3c9a1…` | 同上对账 Git | alpha 的 `common.py` |
| export-ignore 对照文件被排除 | alpha tar 中无 `alpha_local_note.txt` 成员、全 tar 字节扫描无对照标记（归档可直接证“未装入”）；alpha tar 内 `scm_file_list.json` 的 7 项清单也无它 | “为什么被排除”需 Git 侧 `.gitattributes` 规则 + `git check-attr` + `git ls-files`/`git archive` 对照；规则文件在仓根、不在 alpha sdist 内，归档本身不含该属性 | 不能用 `git ls-files`“文件被跟踪”反推它应在 sdist 里（本基线 finder 与 archive 一样剔除它） |
| 仓根文件/未跟踪文件不入包 | 两个 tar 的成员清单与标记扫描均为阴性 | finder 裁剪语义由源码/探针说明 | 仓级 finder 的 17 项全仓清单（那是指向 Git 根的视图，不是任一子包的归档清单） |
| 解包 sdist 可独立再切包 | 解包树 + 其 `PKG-INFO`/egg-info 元数据即可重建出同集合同载荷 tar（第 6 节） | 重建仍使用本机安装的 setuptools-scm 仪器代码 | 原始 Git 仓（重做路径上根本不可达） |

**取证纪律（对应任务要求）**：两份包同版本（且 `scm_version.json` 完全相同）只说明版本推导共享同一 Git 根与标签；文件归属必须以**每个包自己的 tar 成员路径 + 成员字节哈希**为唯一归档证据。本实验里同名 `common.py` 就是反例——若把“同版本 + 同名文件”当作互证，就会把 beta 的 `BETA_COMMON_PAYLOAD_BYTES_0002` 错记到 alpha 名下。任何跨包引用都必须显式标注来源包与成员哈希，不得用另一包的归档为当前包的文件作证。

## 8. 复现方式与证据索引

一键重建对照仓：

```sh
EVID="$TMPDIR/scm-chain-58592"
bash scm-chain-evidence/scripts/setup_fixture.sh   # 生成 repo/、提交、打 v1.0.0
# 探针（逐包）：
cd "$EVID/repo/alpha" && <workspace>/.venv/bin/python "$EVID/scripts/probe_chain.py" > "$EVID/results/probe-alpha.json"
cd "$EVID/repo/beta"  && <workspace>/.venv/bin/python "$EVID/scripts/probe_chain.py" > "$EVID/results/probe-beta.json"
# 构建 / 解包 / 重做 / 比对 / 断言：见 scripts/ 与 results/ 下日志
<workspace>/.venv/bin/python "$EVID/scripts/verify_claims.py"   # 48/48 PASS，退出 0
```

工作区证据包 `scm-chain-evidence/`：

- `results/07-claim-verification.txt`：48 条 PASS/FAIL 断言总表（权威核验输出）；`scripts/verify_claims.py` 可重复执行。
- `results/01-git-facts.txt`～`03-git-blob-sha256.txt`：提交/标签/状态、各根 describe、Git blob 哈希。
- `results/git-ls-files-*.txt`、`git-archive-*-list.txt`：Git 清单对照。
- `results/04-instrument-and-entrypoints.txt`：仪器版本与全部入口。
- `results/probe-{alpha,beta}.json`、`probe-redo-{alpha,beta}.json`：版本/配置/workdir/finder/walk_revctrl 全量探针数据。
- `results/tar-*-list.txt`、`sha256-unpack-*.txt`、`sha256-rebuild-*.txt`、`05-tar-sha256.txt`：tar 清单与字节哈希。
- `results/06-redo-comparison.txt` / `.json`：原包 vs 重做包逐成员比对。
- `logs/`：CLI、探针、两次原构建、两次重做构建的完整 stdout/stderr。
- `dist/{alpha,beta}/*.tar.gz`：两个原始逐包 sdist；`rebuild-dist/{alpha,beta}/*.tar.gz`：解包重做的二代 sdist。
- `unpack/`、`rebuild-unpack/`：对应解包树；`repo/`：对照仓工作树副本；`fixture-repo.bundle`：`git bundle verify` 通过的完整仓（含 `main` 与 `v1.0.0`，可 `git clone fixture-repo.bundle repo` 还原）。

## 9. 边界与备注

- 实验全程在本机沙箱内完成，未访问网络；setuptools-scm 用的是工作区 `.venv` 中可编辑安装的**本基线源码**，因此“finder 排除 export-ignore”是该基线代码的实测行为（关键实现 `vcs-versioning/src/vcs_versioning/_file_finders/_git.py:85-115,192`）；旧版 setuptools-scm 的经典 finder 直接 `git ls-files`、不带 `:(exclude,attr:export-ignore)` 路径限定，结论可能不同，不能外推到其他版本。
- 构建日志中唯一警告是夹具 `pyproject.toml` 使用 `license = { text = "MIT" }` 触发 setuptools 84 的 `project.license` TOML 表弃用提示（计划 2027-02 移除），与 SCM 版本/文件链路无关。
- gzip 流本身的 sha256 会因 tar 头 mtime/压缩时序在重建间变化；本报告所有“字节一致”均指 **tar 成员解出后的内容 sha256**，这才是归档实际字节的稳定证据。
- 原始运行目录在 `$TMPDIR/scm-chain-58592`（本次会话临时区）；工作区 `scm-chain-evidence/` 是完整留存副本，报告中的路径引用以工作区副本为准。
