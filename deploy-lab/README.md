# deploy-lab：wheel 多根安装与启动器选模分歧复现

本目录是一份**完全离线、可重复**的部署诊断实验，使用工作区自带的 PyPA
[`installer`](../src/installer) 1.1.0 真实安装流程（与 `python -m installer`
同一个 `installer.install()` 核心），复现“暂存目录装了同版 wheel、切换发布
目录后 worker 经启动器仍导入旧根模块”的分歧，并区分两类故障：

- **路径/运行配置漂移**：入口文件在新旧根都存在且 RECORD 均有效，但运行配置
  （入口路径 + `PYTHONPATH`）把解析指向旧根。
- **显式 scheme 根本没安装**：配置引用的 `.data/scripts` 条目在目标根不存在，
  该发行版/ scheme 从未映射写入。

## 一键复现

```sh
cd deploy-lab
./run_demo.sh
```

默认使用工作区 `.venv/bin/python`（已 editable 安装本仓库 `src/installer`）；
也可用 `PYTHON=/path/to/python ./run_demo.sh` 指定解释器。全程不访问网络，
wheel 由 `build_wheels.py` 用标准库 `zipfile` 现场构建。

## 实验拓扑

| 映射 | purelib（库） | scripts（启动器/脚本） | data / headers | 安装内容 | 角色 |
| --- | --- | --- | --- | --- | --- |
| `stage`（M_STAGE） | `roots/stage/pylib` | `roots/stage/bin` | `roots/stage/share`、`roots/stage/include` | locprobe + locops | 暂存/旧根（事故中的老位置） |
| `release`（M_RELEASE，跨根拆分） | `roots/release/pylib` | `roots/release-launchers/bin` | `roots/release/share`、`roots/release/include` | locprobe + locops | 候选发布根：库在 `release`，启动器在独立启动器根 |
| `partial`（M_PARTIAL） | `roots/partial/pylib` | `roots/partial/bin` | `roots/partial/share` 等 | 仅 locprobe | 显式 scheme 缺失分支 |

两个发行版均为 `1.0.0`、`py3-none-any`，wheel 字节在所有映射中完全相同
（同一文件重复安装），因此唯一变量是**映射目标**与**运行配置**。

- `locprobe`：库 `locprobe` + `console_scripts` 入口 `loc-worker = locprobe.cli:main`；
  入口执行时把自身进程内 `locprobe.__file__`、`sys.path` 等写入加载日志。
- `locops`：库 `locops` + 入口 `loc-ops`，并携带三个**显式 scheme 载荷**：
  `locops-1.0.0.data/scripts/locops-helper`（`#!python` 占位 shebang）、
  `.data/data/locops/marker.txt`、`.data/headers/locops/locops.h`。

## 五个运行配置（`configs/`，由安装脚本按绝对路径生成）

| 配置 | 启动入口 | `PYTHONPATH` | 观测到的加载位置 | 结论 |
| --- | --- | --- | --- | --- |
| `worker.old.json` | `stage/bin/loc-worker` | `stage/pylib` | `roots/stage/pylib/locprobe/__init__.py` | 旧配置指向旧根（事故复现） |
| `worker.stage-helper.json` | `stage/bin/locops-helper` | `stage/pylib` | `roots/stage/pylib/locops/__init__.py` | 显式 `.data/scripts` 条目安装+shebang 改写正常 |
| `worker.mixed.json` | `release-launchers/bin/loc-worker`（新启动器根） | `stage/pylib`（旧库） | `roots/stage/pylib/locprobe/__init__.py` | 换启动器不换 `PYTHONPATH` 仍选旧模块 |
| `worker.new.json` | `release-launchers/bin/loc-worker` | `release/pylib` | `roots/release/pylib/locprobe/__init__.py` | 切换配置后复核到新模块 |
| `worker.missing.json` | `partial/bin/locops-helper`（不存在） | `partial/pylib` | locprobe→partial；locops `ModuleNotFoundError` | 显式 scheme/发行版未装入该根 |

## 证据产物（`evidence/`）

- `01-wheel-declarations.txt`：两个 wheel 的 zip 成员/权限、`WHEEL`、`METADATA`、
  `entry_points.txt`、wheel 内 `RECORD` 原文。
- `02-mapping-trace.txt`：安装器全过程追踪——WHEEL→root scheme 判定、
  entry_points→生成启动器、每个归档条目经 `_determine_scheme` 的 scheme 判定与
  映射目标、安装后磁盘核对，以及三套 `scheme_dict`。
- `03-disk-and-launchers.txt`：`roots/` 下真实写出的文件树（权限/大小）、
  生成启动器与显式脚本的最终字节（含 installer 写入的 shebang 与模板）、
  data/headers 载荷内容。
- `04-record-reopen.txt`：用 `installer.records` 重新解析每个已安装 RECORD，
  按 purelib scheme 根解析每行并重算哈希；含“同一 RECORD 相对路径在多个根都
  解析成功且哈希相同”的对照。
- `05-scenario-worker.<case>.txt` 与 `scenario-worker.<case>.json`：每个配置的
  启动器 stdout/stderr/rc、独立记录器结果、本轮新增加载记录与判定行。
- `06-load-records.jsonl`：所有进程写入的实际加载位置记录（启动器自记录 +
  本地记录器双仪器）。
- `run-all.log`：一键脚本完整控制台输出。

机器可读中间产物：`logs/mappings.json`（映射与解释器）、
`logs/record-reopen.json`（RECORD 解析/校验结构化结果）、
`logs/load-records.jsonl`（加载记录）。

## 脚本职责

- `build_wheels.py`：纯标准库构建两个 wheel 并校验 wheel RECORD。
- `install_mappings.py`：用真实 `installer.install()` 按三套映射安装，输出追踪，
  生成 `configs/*.json`；每次运行清空重建 `roots/`。
- `collect_materials.py`：汇总 wheel 声明、磁盘文件与启动器原文。
- `reopen_records.py`：重开 RECORD、解析路径、校验哈希、双根对照。
- `record_launcher.py`：独立本地启动器，按正常导入机制解析模块并记录真实 `__file__`。
- `run_scenario.py <config.json>`：按运行配置执行入口 + 记录器，产出单场景证据。

诊断结论与生产排查清单见 [`诊断报告.md`](诊断报告.md)。
