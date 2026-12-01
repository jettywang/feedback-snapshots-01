# pip-compile 发布风险诊断：哪些能从项目声明直接审，哪些必须等后端

适用版本：本仓库 `pip-compile, version 0.1.dev2878`（`pyproject.toml` 声明 `requires-python >= 3.10`）。
所有结论均在**完全离线**条件下用本地包复现，未拉取任何额外项目；复现脚本见
`release-audit-demo/run-all.sh`，原始输出见 `release-audit-demo/transcript.txt`。

---

## 1. 一句话结论

`pip-compile` 对一个本地项目（`pyproject.toml` / `setup.py` / `setup.cfg`）取元数据时有两条互斥路径：

- **静态解析路径**：只 `tomllib` 读 `pyproject.toml`，**不创建任何子进程、不运行构建后端**。能拿到的信息有限但可纯声明审计。
- **后端参与路径**：通过 `pypa/build` + `pyproject-hooks` 在子进程里调用 PEP 517 钩子，真正执行后端代码。动态元数据、build requirements 只有这条路能得到。

判定开关集中在 `piptools/build.py:138`（`attempt_static_parse`）和
`piptools/scripts/compile.py:392-399`（`attempt_static_parse=not bool(build_deps_targets)`）。

---

## 2. 三类信息的可审计性边界

| 信息类别 | 纯项目声明可审？ | 决定条件 | 证据实验 |
|---|---|---|---|
| **运行依赖（runtime）**：`project.dependencies`、`project.optional-dependencies` | 仅当**静态**时可以 | `dynamic` 不含 `dependencies` / `optional-dependencies`，且存在合法 PEP 621 `[project]` | E1（无后端）、E2（动态→必须后端） |
| **build requirements（构建期依赖）**：`build-system.requires` 与 `get_requires_for_build_*` 动态返回值 | **不能**纯静态，必须后端 | 只要出现 `--build-deps-for` / `--all-build-deps`，静态路径被强制关闭 | E3b、E4 |
| **动态元数据**：`dynamic = [...]`（version、dependencies 等由 `setup.py`/后端计算） | **不能**，必须后端 | `maybe_statically_parse_project_metadata` 遇动态依赖直接返回 `None` | E2 |

### 2.1 运行依赖：静态可审的确切条件

`piptools/build.py:42` `maybe_statically_parse_project_metadata()` 是唯一的静态入口，它在三种情况下放弃（返回 `None`，转交后端）：

1. 源文件不是 `pyproject.toml`（`build.py:51`）——`setup.py`/`setup.cfg` 永远走后端。
2. 没有合法 PEP 621 表：缺 `[project]` 或缺 `project.name`（`build.py:61-65`）。
3. `dynamic` 里包含 `dependencies` 或 `optional-dependencies`（`build.py:69-72`）。

通过后，运行依赖直接由 TOML 字面量构造 `InstallRequirement`（`build.py:78-96`），
extras 被加上 `extra == '...'` marker，**没有任何外部代码执行**。

> E1 证据：`static-pkg` 只有静态 `[project]`，输出正确钉出 `click==8.5.1`，
> 而记录后端的 hook 日志文件根本没有被创建（`NO BACKEND PROCESS SPAWNED`）。

### 2.2 build requirements：结构上就无法静态获取

`build_project_metadata()` 在 `build.py:138-143` 明确规定：只要请求了 build targets，
静态解析会直接抛 `ValueError`（“Cannot execute the PEP 517 optional get_requires_for_build* hooks statically”）。
原因是 build requirements 有两个来源，第二个是**运行期函数返回值**：

- 静态部分 `builder.build_system_requires`（来自 `[build-system].requires`）——`build.py:303-304`，
  输出标注 `::build-system.requires`。
- 动态部分 `builder.get_requires_for_build(target)`（PEP 517 钩子，逐 target 调用）——`build.py:305-309`，
  输出标注 `::build-system.backend::<target>`。

> E4 证据：`--all-build-deps` 让记录后端在**独立 PID 子进程**里依次触发
> `get_requires_for_build_editable/sdist/wheel` 三个钩子（外加一次 `prepare_metadata_for_build_wheel`）。
> 生成文件里同一条 `setuptools==84.2.1` 同时带 `::build-system.requires` 与
> `::build-system.backend::editable` 两个来源标注。

### 2.3 动态元数据：声明里根本没有答案

E2 的 `dynamic-pkg` 把 `dependencies` 标为 dynamic，真实依赖 `packaging` 只存在于 `setup.py`。
静态函数命中 `build.py:71` 返回 `None`，于是进入 `_create_project_builder()`（`build.py:219`）→
`_build_project_wheel_metadata()`（`build.py:248`）调用 `prepare_metadata_for_build_wheel`，
由后端回填 `Requires-Dist`，再经 `_prepare_requirements()`（`build.py:262`）读出。

**发布风险点**：这条依赖在 `pyproject.toml` 里不可见，审计者只看声明会漏判；
且其取值依赖后端执行环境（解释器版本、环境变量、已安装包），可复现性弱于静态声明。

---

## 3. 记录型后端 + 本地包：选项组合的代价

记录型后端 `release-audit-demo/pkgs/record-pkg/backend/recordbackend.py` 包装
`setuptools.build_meta`，并在每次 PEP 517 钩子被调用时向日志追加
`时间戳 pid=<子进程号> hook=<钩子名>`。它把“是否真的执行了后端、执行了几次”变成可直接核对的事实。

| 选项组合 | 触发的后端钩子（独立子进程） | 实测耗时 | 代价 / 风险 |
|---|---|---|---|
| 静态项目，普通 compile（E3a / E5-Run E） | **0 个**，无 hook 日志 | ~0.20s | 最快、零代码执行、纯声明可复现 |
| `--build-deps-for wheel`（E3b / E5-Run F） | `prepare_metadata_for_build_wheel` + `get_requires_for_build_wheel`（2 个 PID） | ~0.45s | 执行后端代码；额外引入 build 依赖（`setuptools` 列为 unsafe） |
| `--all-build-deps`（E4 Run C） | 上面 1 个 metadata + editable/sdist/wheel 共 **4 个钩子、4 个 PID** | ~0.64s | 钩子数随 target 线性增长，子进程与环境装配成本最高 |
| `--only-build-deps --all-build-deps`（E4 Run D） | 同样 4 个钩子 | ~0.68s | 运行依赖被丢弃（输出无 `click`），只留构建期依赖 |
| `--no-build-isolation`（E5/G） | 复用当前解释器，不新建环境 | ~0.47s | 要求环境预装全部 PEP 518 依赖，缺包时报 import 错误，远离根因（见 `options.py:306-318` 帮助文本） |
| `--build-isolation`（默认，离线轮仓 E5/H2） | 额外 `DefaultIsolatedEnv` 新建虚拟环境并 `pip install` 构建依赖（`build.py:241-244`） | ~1.2s（离线命中本地轮仓）；联网冷启动实测 ~8s | 子进程里再套一次 pip 安装；联网、供应链、可复现性风险最高 |

要点：

- **`--build-deps-for` / `--all-build-deps` 是“强制后端”开关**：即使 `[project]` 完全静态，
  也会让本可零执行的编译变成多子进程后端调用（对比 E3a 与 E3b）。
- **`setuptools`/`wheel` 这类构建依赖默认归为 unsafe**，普通 compile 里以注释出现，
  需 `--allow-unsafe` 才写入钉版（E3b 注释 vs E4 实钉）。
- **隔离的真实成本是“环境内 pip 安装”**：`build.py:243-244` 先装 `build_system_requires`
  再装 wheel 钩子返回值。沙箱禁网时该步骤直接失败（实测 `pypi.org:443` 被拒），
  必须用 `PIP_NO_INDEX=1` + `PIP_FIND_LINKS=<本地轮仓>` 才能离线完成。

---

## 4. 为什么两次输出相同，执行过程也可能不同

这是本诊断最容易误判的地方：**钉版文本相等 ≠ 解析路径相等**。已用三组对照证明。

### 4.1 静态路径 vs 强制后端路径（E5，Run E 与 Run F）

同一 `record-pkg`，两种跑法的运行期钉版逐字节相同（`click==8.5.1`）：

- Run E（默认）：静态解析命中，**零后端子进程**，~0.22s。
- Run F（加 `--build-deps-for wheel`）：同样的 `click` 结果，但触发 2 个后端子进程，~0.47s，
  并额外产出 build 依赖段。

结论：输出只反映“最终选中的版本”，不反映“为得到它执行了什么”。要区分必须看 hook 日志/进程，
而不是 diff `requirements.txt`。对应调用差异在 `compile.py:396` 的 `attempt_static_parse` 取值。

### 4.2 冷编译 vs 暖编译（E8，仓库类不同）

同一 `static-pkg` 连跑两次，输出完全一致，但底层仓库对象不同（用 `sitecustomize` 注入探针实测）：

- **冷跑**（无既有输出文件）：只使用 `PyPIRepository`（`compile.py:312`）。
- **暖跑**（已存在 `requirements.txt` 且未 `--upgrade`）：`compile.py:328-355` 解析旧钉版，
  用 `LocalRequirementsRepository` 代理（探针打印 `ACTIVATED with 1 existing pins`）。
  其 `find_best_match()`（`repositories/local.py:74-83`）优先用既有钉版满足约束，
  `get_hashes()`（`local.py:88-99`）在满足时直接复用旧哈希、不再回源。

结论：暖编译可能根本不访问索引即可得到相同结果，冷编译则必须回源。
相同输出背后的网络行为与缓存命中路径不同。

### 4.3 隔离 vs 非隔离（G vs H2）

`buildreq-pkg` 在两种隔离模式下生成的钉版集合一致（`packaging` / `wheel` / `setuptools`），
但非隔离仅复用当前环境（~0.47s），隔离模式新建虚拟环境并在其中 pip 安装构建依赖（~1.2s 离线 / ~8s 联网）。
分歧点在 `build.py:231-245`：`isolated=False` 直接 `build.ProjectBuilder`，
`isolated=True` 走 `DefaultIsolatedEnv` 两次 `env.install(...)`。

---

## 5. 维护人对照：每条结论 → 实际调用

| # | 结论 | 入口 / 调用 | 位置 |
|---|---|---|---|
| 1 | 静态解析仅读 TOML，动态依赖即放弃 | `maybe_statically_parse_project_metadata` | `piptools/build.py:42`、动态判定 `:71` |
| 2 | 静态运行依赖由 TOML 字面量构造 | `InstallRequirement(Requirement(req), ...)` | `piptools/build.py:78-96` |
| 3 | 请求 build target 时禁止静态解析 | `build_project_metadata` 内 `ValueError` | `piptools/build.py:138-143` |
| 4 | 非隔离直接构造 builder；隔离新建环境并装依赖 | `_create_project_builder` | `piptools/build.py:219-245`（`:241-244` 两次 install） |
| 5 | 运行依赖来自后端 `Requires-Dist` | `_build_project_wheel_metadata` → `_prepare_requirements` | `piptools/build.py:248`、`:262-287` |
| 6 | build 依赖的两个来源与来源标注 | `_prepare_build_requirements` | `piptools/build.py:290-315`（`:303` 静态、`:306` 钩子） |
| 7 | CLI 决定静态/后端、汇总两类约束 | `cli` 调 `build_project_metadata` | `piptools/scripts/compile.py:392-411`（开关 `:396`） |
| 8 | 暖编译用本地钉版代理 | `LocalRequirementsRepository(...)` | `piptools/scripts/compile.py:353-355` |
| 9 | 代理优先满足既有钉版 / 复用哈希 | `find_best_match` / `get_hashes` | `piptools/repositories/local.py:74-99` |
| 10 | 传递依赖解析时后端再次参与（非本地区） | `repository.get_dependencies(ireq)` | `piptools/resolver.py:465`、`:483`；实现 `piptools/repositories/pypi.py:219-255` |
| 11 | `--no-build-isolation` 的前置条件与报错特征 | `build_isolation` 选项帮助 | `piptools/scripts/options.py:306-318` |
| 12 | build target 取值与三个合法目标 | `BuildTargetT` / `ALL_BUILD_TARGETS` | `piptools/scripts/options.py:14-16`、选项 `:431-455` |
| 13 | 解析结果依赖缓存（另一处“同输出不同过程”来源） | `DependencyCache` | `piptools/cache.py:61-116`；`compile.py:495-496` |

补充：第 10 行说明后端参与不止发生在本地项目入口——解析传递依赖时，
`PyPIRepository.get_dependencies()`（`pypi.py:219`）会准备/构建 sdist，
对无 wheel 的来源同样触发构建后端。本实验因本地轮仓全为 wheel 而未走到该分支。

---

## 6. 给发布审计的可操作清单

- **优先静态化**：能不写 `dynamic` 就不写；运行依赖放进 `[project].dependencies`，
  让 `maybe_statically_parse_project_metadata` 命中，编译零后端执行、可纯声明审计。
- **把 build 依赖当独立面审计**：用 `--all-build-deps --allow-unsafe` 单独出一份构建期清单，
  核对 `::build-system.requires`（声明可审）与 `::build-system.backend::*`（钩子动态返回，不可静态审）。
- **动态依赖必须留痕**：凡 `dynamic` 命中，审计不能只看 `pyproject.toml`；
  应固定后端版本与环境（锁定 `build-system.requires`、必要时 `--no-build-isolation` + 受控基础镜像）。
- **隔离环境离线化**：禁网 CI 里设置 `PIP_NO_INDEX=1` 与 `PIP_FIND_LINKS` 指向受信本地轮仓，
  否则 `--build-isolation`（默认）会在子进程 pip 安装阶段失败或被迫联网。
- **不要用输出 diff 判断执行差异**：相同 `requirements.txt` 可能来自静态/后端、冷/暖、隔离/非隔离
  六种不同过程；需结合 hook 日志（本 demo 的记录后端）、进程与缓存命中记录判断真实执行面。

---

## 附：复现方式

```bash
# 完全离线；从当前解释器已安装包构建本地轮仓，不下载任何项目
bash release-audit-demo/run-all.sh
```

- 本地包夹具：`release-audit-demo/pkgs/`（static / dynamic / record / buildreq 四类）。
- 记录型后端：`release-audit-demo/pkgs/record-pkg/backend/recordbackend.py`。
- 轮仓构建器（从已安装 dist-info 重打带合法 `RECORD`/`entry_points.txt` 的 wheel）：
  `release-audit-demo/bin/make_wheels.py`。
- 冷/暖仓库类探针：`release-audit-demo/instrument/sitecustomize.py`（经 `PYTHONPATH` 注入）。
- 已固化的一次完整原始输出：`release-audit-demo/transcript.txt`。
