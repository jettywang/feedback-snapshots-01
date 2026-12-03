# cibuildwheel 安全试验就绪检查（离线演练）

发布机需要区分两件事：

- **环境建好了**：cibuildwheel 已经为某个目标创建了测试虚拟环境（`cibuildwheel/venv.py` 的
  `virtualenv()` 完成，`venv-test-<arch>` 目录存在）。
- **有资格做安全试验**：该目标实际使用的**解释器**、**测试依赖来源**（`BuildOptions.test_requires`
  / `test_extras`，包括本地 `-r` 需求文件的内容哈希）与**待核对轮包**（wheel 路径 + sha256 +
  名称/版本）三者已经绑定一致，建环境、安装、进入测试命令三个边界都有替身记录且安装被确认成功，
  测试命令确实从**批准的测试目录**进入。

“venv 目录存在”或“旧目录里有一份 passed 回执”都不能推出第二件事。

本目录与 `cibuildwheel/readiness.py`、`bin/readiness_drill.py`、
`unit_test/readiness_test.py` 一起，给 cibuildwheel 现有的测试接入加了一个**完全离线、可重复
演练**的就绪检查与验收脚本。

## 与 cibuildwheel 真实流程的对应

演练不另造配置体系，而是走 cibuildwheel 自己的配置解析与阶段边界：

| 演练阶段（替身记录） | cibuildwheel 真实位置 | 记录的输入 |
| --- | --- | --- |
| 建环境 `environment-create` | `cibuildwheel/platforms/macos.py` 的 `Testing wheel...` 段调用 `cibuildwheel/venv.py:virtualenv()`；linux/windows 同构 | 请求的 Python 版本、基础解释器、venv 路径、等价 argv、激活后的 `VIRTUAL_ENV`/`PATH`、探针观测到的真实解释器身份 |
| 安装 `dependency-install`（两次调用） | `macos.py` 中先 `pip install <wheel>[test_extras]`，再 `pip install *test_requires` | 每次 pip argv（含 arch 前缀）、wheel 工件哈希、`test_requires` 原样令牌、本地 `-r` 文件 sha256 与输入指纹 |
| 进入测试命令 `test-command` | `macos.py` 用 `copy_test_sources()` 复制 `test_sources`，再 `shell_with_arch(prepare_command(test_command), cwd=test_cwd, env=virtualenv_env)` | 完整 shell argv、cwd、关键环境变量、绑定指纹；并真实执行批准的本地检查脚本写出回执 |

演练的目标计划由真实的 `cibuildwheel.options.Options` 解析 fixture 里的
`cibuildwheel.toml`（默认值 → 配置文件 → overrides → 环境变量同一套级联）后，对每个批准的
cibuildwheel 标识符调用 `options.build_options(identifier)` 得到。

## 目录内容

- `readiness/fixtures/release-machine/`：演练用的“发布机根目录”模板（提交在仓库里）。
  - `cibuildwheel.toml`：普通 cibuildwheel 配置，`test-command` / `test-sources` /
    `test-requires = ["-r", "requirements/security-tests.txt"]` 全部使用仓库内**本地相对路径**，
    不引用任何索引或网络地址。
  - `approvals.json`：发布机的两份独立批准（目标 A `cp312-macosx_arm64` /
    `REL-SEC-20261204-A`，目标 B `cp312-macosx_x86_64` / `REL-SEC-20261204-B`）。两套合法
    目标共用同一依赖输入文件与同一个合成轮包（`shared_material_group`），但各有各的批准号、
    venv、测试 cwd 与证据链。
  - `requirements/security-tests.txt`：共用的已确认依赖输入（钉版 `pytest==9.2.0`，与本地
    基线环境同版本）。
  - `tests/current/test_security_trial.py`：当前批准的测试入口。它在测试命令阶段被**真实执行**，
    独立重算轮包与需求文件 sha256、核对解释器版本、检查 wheel 元数据，并写 JSON 回执。
  - `legacy-tests/`：故意混入的**旧测试目录对照**。其中 `readiness-receipt.json` 声称目标 B
    在上一周期已 verified，但绑定的是旧解释器 `3.11.9`、旧依赖指纹和
    `security_demo-1.0.0` 旧轮包；扫描器必须把它判为 `legacy-stale` 并证明没有任何阶段引用它。
- `cibuildwheel/readiness.py`：就绪检查核心库（指纹、哈希链账本、记录替身、扫描器、
  验证器、演练/恢复编排、中文报告）。
- `bin/readiness_drill.py`：命令行入口 `rehearse` / `resume` / `verify` / `all`。
- `unit_test/readiness_test.py`：验收测试，逐条覆盖题面验收证据。
- `readiness/drill-run/`：本地跑 `all` 生成的一份示例证据（已加入 `.gitignore`，可随时删除重跑）。

## 一键离线演练

```sh
# 1) 验收测试（11 个用例，约 5 秒，无网络、无真实 pip/venv 下载）
.venv/bin/python -m pytest -q -o addopts= unit_test/readiness_test.py

# 2) 完整剧情：故障演练 -> 同一输入恢复 -> 独立验证
.venv/bin/python bin/readiness_drill.py all
# 默认工作目录 readiness/drill-run；也可显式指定：
.venv/bin/python bin/readiness_drill.py all --workdir "$TMPDIR/cibw-readiness"
```

也可以分步执行，便于值班复核：

```sh
.venv/bin/python bin/readiness_drill.py rehearse --workdir readiness/drill-run
# 此时 A 已 qualified；B 在 dependency-install/test-requires 记录 #7 处 ABORTED。
.venv/bin/python bin/readiness_drill.py verify   --workdir readiness/drill-run
# 独立重算哈希链与三向绑定；故障状态本身不是证据损坏，verify 仍应 OK。
.venv/bin/python bin/readiness_drill.py resume   --workdir readiness/drill-run
# 核对依赖输入指纹未变后，只追加 B 缺失的安装与测试阶段。
.venv/bin/python bin/readiness_drill.py verify   --workdir readiness/drill-run
```

退出码：场景/校验通过为 `0`；演练预期未命中或证据校验失败为 `1`；参数/用法错误为 `2`。

## 演练剧情与判定

`rehearse`（开启故障注入）按顺序运行两个目标：

1. **目标 A**：替身依次记录 `environment-create` → `dependency-install:wheel` →
   `dependency-install:test-requires` → `test-command`；批准的本地检查脚本真实运行并写出
   5 项全过的回执。A 判定 `ready-for-security-test`，生成
   `.readiness/run-basis/security-trial-a.json` 作为可独立核对的运行依据。
2. **目标 B**：建环境与 wheel 安装记录成功；在第二个目标的 `test-requires` 安装**输入已记录
   之后**，替身按故障策略中止（`outcome=aborted`，并抛 `StageAborted`）。运行器按目标隔离
   异常，不影响 A（A 先运行；即使顺序相反，每个目标也独立捕获失败）。B 判定
   `install-failed`，恢复点为 `dependency-install / test-requires`。
3. **旧目录对照**：扫描器输出 `legacy-tests` 为 `legacy-stale`，列出轮包 sha、依赖指纹、
   解释器版本三项不一致；`tests/current` 为 `approved-test-source`；验证器确认
   `ledger.jsonl` 中没有任何输入引用 `legacy-tests`。

关键产物（都在 `<workdir>/.readiness/`）：

- `ledger.jsonl`：只追加、带 `prev_hash`/`record_hash` 的哈希链阶段记录，每条含完整输入。
- `plans.json`：从真实 cibuildwheel 配置解析出的两个目标计划与绑定指纹。
- `report-rehearsal.txt` / `report-rehearsal.json`：**故障点**判定快照（A 可用、B 待恢复）。
- `report.txt` / `report.json`：最近一次运行的报告（`resume` 后为两目标均合格的最终视图，
  并在 `report.json.resume` 记录恢复过程）。
- `run-basis/<target>.json`：成功目标的运行依据（解释器身份、依赖来源哈希、轮包哈希、
  测试命令、账本记录序号、测试回执路径）。
- `test-results/<target>-<phase>-<attempt>.json`：批准测试脚本写出的独立回执。
- `control-report.json`：旧测试目录对照结论。
- `verification.json` / `state.json`：独立校验项与目标状态快照。

`verify` 会重算整条哈希链、磁盘上 wheel/需求文件的 sha256、计划指纹、阶段顺序、
运行依据与测试回执的一致性、旧目录排除以及状态一致性（示例运行 15 项检查全过）。
任何人拿到 `<workdir>` 与 `run-basis/*.json`，都可以用同一条 `verify` 命令独立复核
成功目标的运行依据，不需要信任演练进程的内存状态。

## 何时从同一依赖输入重开

`resume` 对每个未合格目标先做 `check_resume_inputs`：

- **可以从同一依赖输入重开（只补未确认阶段）**：需求文件字节 sha256、`test_requires`
  令牌、`test_extras`、轮包 sha256、venv 解释器身份与账本记录一致。此时不重建环境、不重装
  轮包，只追加 `phase=resume, attempt=2` 的 `test-requires` 安装与测试命令记录；重放的
  pip argv 与输入指纹和中止那次**完全一致**（测试断言对此逐项比对）。
- **必须从 `environment-create` 重新开一轮批准**：依赖输入变化（需求文件内容、
  `-r` 来源、`test_requires` 令牌或 extras）、解释器身份变化、轮包内容/身份变化，或 venv
  目录缺失。此时旧绑定指纹失效，`resume` 会把目标标为 `restart-required` 并给出原因，
  不会用旧材料冒充新批准；应在新的依赖输入/轮包上重新走建环境 → 安装 → 测试全链。

一句话：**恢复点跟随“未确认的最高阶段”，但恢复的前提是三向绑定指纹不变；指纹变了就重开。**

## 离线与替身边界

- 不访问网络：依赖安装由 `RecordingDouble` 记录 argv 并写安装回执，不执行 pip；轮包是
  `cibuildwheel/readiness.py` 用 stdlib `zipfile` 合成的确定性本地 wheel（固定时间戳、
  含合法 `METADATA`/`WHEEL`/`RECORD`）。
- 建环境替身会在 `.readiness/venvs/<target>/` 下生成 `pyvenv.cfg`、环境回执和一个
  `bin/python` 包装脚本，后者 `exec` 演练进程使用的真实解释器（本机 `.venv` 的
  Python 3.12.11），因此探针与批准测试脚本观测到的解释器版本是真实的。
- 唯一真实执行的子进程是批准的本地检查脚本 `tests/current/test_security_trial.py`
  （纯标准库），它在测试命令阶段被替身记录并运行。
- 剧情中的“中止”是演练故障策略（`default_fault_policy`），不是 cibuildwheel 自身行为；
  关闭注入用 `rehearse --no-fault`，两个目标都会走完全程。

## 接入真实发布机

核心 API 可直接复用：

```python
from pathlib import Path
from cibuildwheel.readiness import run_rehearsal, resume_run, verify_evidence

outcome = run_rehearsal(Path("release-root"), inject_failure=True)
assert outcome.scenario_matched
result = resume_run(Path("release-root"))
report = verify_evidence(Path("release-root") / ".readiness")
```

接入真实流水线时，把 `readiness/fixtures/release-machine/approvals.json` 换成发布机自己的
批准清单（每个合法 cibuildwheel 标识符一条批准），把 `RecordingDouble` 换成调用
`cibuildwheel.venv.virtualenv` / `cibuildwheel.util.cmd.call` 的真实执行器（记录结构与
`StageRecord` 保持一致即可），三向绑定、哈希链、旧目录对照与恢复判定逻辑无需改动。
