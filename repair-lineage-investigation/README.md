# cibuildwheel 修复阶段谱系调查（可复验）

题目：依赖包在构建后还有一段修复步骤；审阅时需要判断某份 wheel 到底走过哪一步、被谁选中发布。
本目录是一个**可重复执行的数字取证调查**：用本地合成 wheel 与“只记录动作”的修复替身，
按 cibuildwheel 4.3.5（冻结种子 `456734b79027c5401c67ae013fd42469eb056858`）的真实阶段顺序，
并排回放两个场景，并产出可回查的调用记录、内容摘要、搬移证据与值班报告。

- 一键复验：`bash repair-lineage-investigation/reproduce.sh`（仓库根目录执行；纯本地、无网络）
- 值班报告（每次运行重新生成）：`archive/reports/duty-report.md`
- 机器可读谱系与校验：`archive/reports/lineage.json`、`archive/reports/grounding.json`
- 便携归档包：`dist/cibw-repair-lineage-archive.tar.gz`（附 `.sha256`）

## 结论速览（本次规范运行）

| 场景 | 修复替身行为 | 选择/搬移 | 最终状态 | 关键对象 SHA-256 |
| --- | --- | --- | --- | --- |
| `case-rename` 正常改名修复 | 1 份候选，tag `linux_x86_64 → manylinux_2_17_x86_64`（文件名+`WHEEL` 同步改写、RECORD 重封） | 唯一候选被选中，经 cibuildwheel 真实 `util.file.move_file` 搬入 `wheelhouse/` | **已发布** | 发布物 `0660dd40d6e456ff51adfd8da17ea4016ce926445b92806c50767484c36ce736` |
| `case-candidates` 只留候选即结束 | 一次调用产出 3 份候选（manylinux_2_17 / manylinux_2_28 / musllinux_1_2）+ 诊断文件 | 多候选守卫 `RepairStepProducedMultipleWheelsError` 触发，**不选择、不搬移** | **候选留暂存，待复核** | 同名 C1 候选 `3ef2f04860ac37e2542df21f25508c4b2774781cfb9b71902e33b2156ba628bd` |

两案的 build 输入是**字节同一**的原始 wheel（`a11818e9ca8b56a45fb24651a11b08b148c18994145238f82e162fe8b3bdaf0e`），
因此对照是“同一份构建产物 × 两种修复策略”。

**同名陷阱**：`depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl` 这个文件名在两侧都存在——

- A 侧在 `cases/case-rename/wheelhouse/`（正式发布，摘要 `0660dd40…`，有调用+搬移三重证据）；
- B 侧在 `cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/repaired_wheel/`（未拣选候选 C1，摘要 `3ef2f048…`，无任何搬移记录）。

文件名相同但内容不同；只按文件名/目录名归因会把 B 的待复核候选误判为正式发布。
正确归因靠三段证据串联：**调用记录里实际 `{wheel}` 输入的摘要 → 修复动作产出摘要 → 最终 move 台账的源/目标摘要**。

## cibuildwheel 真实阶段依据（锚点在冻结源码中逐行校验，27/27 命中）

调查没有臆造流程；编排器复刻的阶段与目录角色均能在本仓库源码中定位（运行
`.venv/bin/python -m cibw_forensics.grounding` 可重新校验，结果写入 `archive/reports/grounding.json`）：

| 阶段 | 真实实现位置（种子快照行号） | 调查中的对应物 |
| --- | --- | --- |
| `before_all` | `cibuildwheel/platforms/macos.py:474-481` | 记录返回码的合成 hook 事件 |
| `before_build` | `cibuildwheel/platforms/macos.py:526-531` | 同上 |
| 构建出原始 wheel | `cibuildwheel/platforms/macos.py:498-604`；Linux 容器内 `cibuildwheel/platforms/linux.py:317-383` | `wheel_factory.synthesize_raw_wheel` 生成合法 wheel 到 `built_wheel/` |
| 修复步骤 | `cibuildwheel/platforms/macos.py:611-629`（`prepare_command(repair_command, wheel=built_wheel, dest_dir=repaired_wheel_dir, …)` 后 `shell`）；`cibuildwheel/platforms/linux.py:392-401` | 用同一占位符契约 `{wheel}`/`{dest_dir}` 子进程调用 `repair_double.py` |
| 真实默认修复命令 | `cibuildwheel/resources/defaults.toml:67` `auditwheel repair -w {dest_dir} {wheel}`；`:70` `delocate-wheel … -w {dest_dir} -v {wheel}` | 替身命令形状与之一致（`… -w <dest_dir> <wheel>`），行为换成只记录的脚本 |
| 修复后选择 | macOS/Windows `repaired_wheel = next(repaired_wheel_dir.glob("*.whl"))`（`macos.py:634`、`windows.py:583`）；Linux 多份即 `raise RepairStepProducedMultipleWheelsError(...)`（`linux.py:405-411`，异常类见 `cibuildwheel/errors.py:92`） | A 案唯一候选被选；B 案 3 份触发同一真实异常类并中止 |
| 审计阶段 | `cibuildwheel/audit.py:30` `run_audit`；调用点 `macos.py:643` | 合成回放无 audit 配置，显式记录 `skipped` 及原因 |
| 测试阶段 | `macos.py:645-792`（安装 `repaired_wheel` 并跑 `CIBW_TEST_COMMAND`） | 合成 wheel 非可安装包，显式记录 `skipped` |
| 最终搬移发布 | `macos.py:797-803`：`output_wheel = output_dir.joinpath(repaired_wheel.name)`；`moved_wheel = move_file(repaired_wheel, output_wheel)`；共享实现 `cibuildwheel/util/file.py:151-176`（覆盖目标、建父目录、`shutil.move` 跨文件系统、返回 resolve 路径）；Linux 先 `mv` 到容器 `/output`（`linux.py:508-510`）再 `copy_out` 回 host `output_dir`（`linux.py:517`） | A 案直接调用**真实的** `cibuildwheel.util.file.move_file` 搬入 `wheelhouse/`，并写 `moves/*.jsonl` 台账 |
| 暂存清理 | `macos.py:806` `shutil.rmtree(identifier_tmp_dir)`；Linux 临时目录在容器内随容器销毁 | 取证保留：不删暂存树，每目录写 `stage-state.json`（全文件摘要清单 + 保留说明） |
| 文件名 tag 解析 | `cibuildwheel/util/packaging.py:16` `parse_wheel_filename`，`find_compatible_wheel`/`is_abi3_wheel` | 合成 wheel 文件名与内部 `WHEEL Tag` 一致，并用 `packaging` 独立解析验证 |

## 目录与证据地图

```
repair-lineage-investigation/
├── README.md                     # 本手册
├── reproduce.sh                  # 一键：锚点校验 → 回放 → 分析 → 17 项校验 → 打包
├── conftest.py
├── cibw_forensics/
│   ├── wheel_factory.py          # 确定性合成 wheel（合法 ZIP+dist-info+RECORD）与 tag 重打包变换
│   ├── repair_double.py          # 只记录动作的修复替身 CLI（JSONL 调用/动作台账）
│   ├── orchestrate.py            # 按真实阶段编排两案；调用替身；用真实 move_file 搬移；写台账
│   ├── analyze.py                # 重建谱系、17 项机器校验、生成中文 duty-report.md
│   ├── verify.py                 # 独立校验入口（退出码即结论）
│   ├── grounding.py              # 在冻结 cibuildwheel 源码中校验 27 个阶段锚点
│   └── evidence.py               # SHA-256、JSONL、清单等基础件（仅标准库）
├── tests/test_investigation.py   # 端到端/确定性/交付归档校验（4 个测试）
├── dist/                         # 便携归档 tar.gz + sha256
└── archive/                      # 本次规范运行的全部证据（reproduce.sh 会重建）
    ├── RUN_MANIFEST.json         # 运行元数据 + 全部证据文件摘要清单
    ├── calls/
    │   ├── case-rename.calls.jsonl       # A 案修复调用：argv/cwd/env/输入摘要/逐动作摘要/产出
    │   └── case-candidates.calls.jsonl   # B 案修复调用：一次调用产出 3 候选
    ├── moves/
    │   ├── case-rename.moves.jsonl       # A 案最终搬移证据（move_id、源/目标摘要、机制）
    │   └── case-candidates.moves.jsonl  # 空台账（0 条搬移，显式保留台账槽位）
    ├── reports/
    │   ├── duty-report.md        # 值班报告（中文，人读）
    │   ├── lineage.json          # 完整谱系图 + 校验结果（机读）
    │   └── grounding.json        # 27 条源码锚点与行号
    └── cases/
        ├── case-rename/
        │   ├── logs/stages.jsonl # 逐阶段事件（含准备好的命令、返回码、搬移记录）
        │   ├── pipeline/cp312-cp312-linux_x86_64/
        │   │   ├── built_wheel/depfix-…-linux_x86_64.whl          # 实际交给修复的内容（保留）
        │   │   ├── repaired_wheel/                                # 修复 dest_dir；搬移后为空
        │   │   └── stage-state.json                               # 暂存清单 + 取证保留说明
        │   └── wheelhouse/
        │       ├── depfix-…-manylinux_2_17_x86_64.whl             # ★ 真正发布对象
        │       └── RELEASE_MANIFEST.json                          # 发布拣选 + 四跳祖先链
        └── case-candidates/
            ├── logs/stages.jsonl
            ├── pipeline/cp312-cp312-linux_x86_64/
            │   ├── built_wheel/depfix-…-linux_x86_64.whl          # 同一原始输入
            │   ├── repaired_wheel/
            │   │   ├── depfix-…-manylinux_2_17_x86_64.whl        # ★ 同名候选 C1（未发布）
            │   │   ├── depfix-…-manylinux_2_28_x86_64.whl        # 候选 C2
            │   │   ├── depfix-…-musllinux_1_2_x86_64.whl         # 候选 C3
            │   │   └── repair-diagnostics.txt                    # 替身留下的候选说明（其他文件）
            │   └── stage-state.json
            └── wheelhouse/release-status.json                     # released=false + 中止原因 + 待复核清单
```

## 值班追查手册（人工复验步骤）

```sh
# 0) 一键重建并校验（仓库根目录）
bash repair-lineage-investigation/reproduce.sh

# 1) 看裁决
sed -n '1,22p' repair-lineage-investigation/archive/reports/duty-report.md

# 2) 修复到底被调用了几次、收到的是哪份内容（JSONL 每行一条）
jq -r '[.call_id,.case_id,.mode,.input.basename,.input.sha256,(.outputs|length)] | @tsv' \
  repair-lineage-investigation/archive/calls/*.calls.jsonl

# 3) A 案最终搬移证据（真实 move_file；源/目标摘要必须相同）
jq . repair-lineage-investigation/archive/moves/case-rename.moves.jsonl

# 4) 磁盘上所有 wheel 的真实摘要（注意同名两份）
find repair-lineage-investigation/archive/cases -name '*.whl' -exec shasum -a 256 {} +

# 5) B 案为什么没有发布
jq . repair-lineage-investigation/archive/cases/case-candidates/wheelhouse/release-status.json
grep -n 'multiple-candidates-abort' repair-lineage-investigation/archive/cases/case-candidates/logs/stages.jsonl

# 6) 独立跑机器校验与测试
cd repair-lineage-investigation
../.venv/bin/python -m cibw_forensics.verify
../.venv/bin/python -m pytest tests -q -o addopts=
```

把 `dist/cibw-repair-lineage-archive.tar.gz` 拷到任意目录解压后，
对解压出的 `archive/` 运行 `python -m cibw_forensics.verify --archive <解压路径>/archive`
（或在解压目录内 `python -m cibw_forensics.analyze`），结论不变——归档自包含、可异地复验。

## 设计与保真边界

- **合成制品是真 wheel**：6 份 wheel 均为合法 ZIP，含 `METADATA/WHEEL/RECORD/top_level.txt`
  与包文件；`unzip -t` 通过，`RECORD` 内 34 条哈希/长度全部核对一致，文件名与 `WHEEL Tag`
  可被 `packaging.utils.parse_wheel_filename` 解析。ZIP 时间戳固定、载荷固定，
  因此两次独立运行的全部 wheel 字节与 SHA-256 完全一致（有确定性测试守护）。
- **修复替身只记录动作**：`repair_double.py` 不做任何真实平台修复，只按脚本执行
  “改名重 tag 重打包”或“生成多候选”，并把 argv、cwd、相关环境、输入摘要、
  每个文件动作的前后摘要追加到 JSONL。它只写 `{dest_dir}`，与 `auditwheel`/`delocate` 契约一致；
  **选择与最终搬移由编排器（扮演 cibuildwheel）完成**，替身不碰 `wheelhouse/`。
- **复用真实机制**：编排器优先导入本仓库 editable 安装的 cibuildwheel 4.3.5，
  用 `cibuildwheel.util.helpers.prepare_command` 展开 `{wheel}`/`{dest_dir}`，
  用 `cibuildwheel.util.file.move_file` 执行 A 案最终搬移，并实例化真实的
  `RepairStepProducedMultipleWheelsError` 记录 B 案中止；缺少 cibuildwheel 时自动退回
  语义等价的标准库实现（台账会记录实际机制）。
- **取证保留与真实清理的差异是有意的**：真实 cibuildwheel 成功后会
  `shutil.rmtree(identifier_tmp_dir)`（`macos.py:806`），Linux 暂存还在容器内；
  本调查为了“回查实际交给修复的内容和留在暂存处的其他文件”，保留整棵暂存树，
  并在每个 `stage-state.json` 的 `retention_note` 中注明这一点。
- **不触网、不构建真实依赖**：无需 Docker、无需系统 Python、无需安装项目；
  仅使用 Python 标准库（可选使用仓库 `.venv` 里的 cibuildwheel/packaging 增强保真）。
- **17 项机器校验**覆盖：27 锚点命中、两案调用记录与输入留存、A 案四跳谱系、
  搬移台账与字节不变、改名摘要变化、B 案零发布/零搬移/三候选、同名异摘要陷阱、
  受控同输入、ZIP 完整性、RUN_MANIFEST 摘要一致、阶段序列、裁决完整性。

## 复现入口一览

| 命令 | 作用 |
| --- | --- |
| `bash repair-lineage-investigation/reproduce.sh` | 全量重建 + 分析 + 校验 + 打 tar 包 |
| `.venv/bin/python -m cibw_forensics.grounding`（在 `repair-lineage-investigation/` 内） | 只校验 cibuildwheel 源码阶段锚点 |
| `.venv/bin/python -m cibw_forensics.orchestrate` | 只重建 `archive/` 证据 |
| `.venv/bin/python -m cibw_forensics.analyze` | 重建 `reports/` 并返回校验退出码 |
| `.venv/bin/python -m cibw_forensics.verify` | 只跑 17 项校验 |
| `.venv/bin/python -m pytest repair-lineage-investigation/tests -q -o addopts=` | 4 个自动化测试（含 tmp 端到端与交付归档校验） |
