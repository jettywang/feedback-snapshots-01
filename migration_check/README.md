# 兼容标签迁移 · 本机可重放核对包

面向“跨平台 Python 打包工具更新 wheel 兼容标签”的迁移核对演练。数据全部为合成
数据（发行版本 `kestrel_runtime 2.4.1`），但选包评分**真实调用本仓库的
`dep_logic.tags.EnvSpec`**（按目标解释器 / ABI / 平台标签计算兼容评分），
不是另写一套近似逻辑。

## 一条命令重放

```bash
# 在仓库根目录
.venv/bin/python migration_check/replay.py run
# 或
./migration_check/replay.sh run
```

`run` 会依次计算三个迁移阶段 + 一个旧清单回退复算，执行 10 条验收断言，
并把全部产物写入 `migration_check/output/`；任一断言失败时退出码为 1。

其他入口：

```bash
.venv/bin/python migration_check/replay.py verify    # 只跑断言并打印矩阵
.venv/bin/python migration_check/replay.py rollback  # 只生成值班回退产物
.venv/bin/python -m pytest tests/migration -q        # 回归测试
```

产物不含时间戳，重复运行逐字节一致，可用来确认“本机重放”稳定：

```bash
shasum -a 256 migration_check/output/*
.venv/bin/python migration_check/replay.py run >/dev/null
shasum -a 256 migration_check/output/*   # 两次摘要应相同
```

## 目录与输入

- `data/manifest-v1-old.json`：切换前旧清单，7 个合成 wheel 文件名 + 独立
  发行件标识 `artifact_id`（旧 ABI、cp311/cp312 当前 ABI、py3 通用平台件、
  py3-none-any、macOS arm64、Windows amd64）。
- `data/manifest-v2-parallel.json`：并行期/提交后清单，是 v1 的超集（9 件），
  新增新构建端的 `cp312-cp312-manylinux_2_28_x86_64` 与
  `cp313-cp313-manylinux_2_28_x86_64`。
- `data/targets-v1-old.json` / `data/targets-v2-new.json`：两版目标标签目录，
  每个目标用 `EnvSpec.from_spec(requires_python, platform, implementation)`
  描述；两版差异即本次“兼容标签更新”。
- `data/patch-coverage.json`：既有补丁 `KR-PATCH-241-01` 对
  `artifact_id` 的验证台账；覆盖只按独立发行件标识精确匹配。
- `replay.py`：装载数据 → dep-logic 评分 → 确定性排序 → 补丁覆盖关联 →
  不变量断言 → 生成 JSON/CSV/Markdown。
- `output/`：已生成的核对结果（可直接交给值班/评审）。

## 阶段定义（每次重放固定）

| 阶段 | 目标目录 | 清单 | 含义 |
| --- | --- | --- | --- |
| `before` 切换前 | `targets-v1-old` | `manifest-v1-old` | 旧标签规则 + 旧发行件 |
| `parallel` 并行期 | `targets-v1-old` | `manifest-v2-parallel` | 新构建件已在同一发行版本上架，旧标签规则仍生效 |
| `after` 提交之后 | `targets-v2-new` | `manifest-v2-parallel` | 新标签目录生效 |
| `rollback` 回退复算 | `targets-v1-old` | `manifest-v1-old` | 仅由旧清单复算值班回退结果 |

## 选包与覆盖判定

1. 对每个目标、每个清单件调用 `EnvSpec.wheel_compatibility(filename)`，
   得到评分四元组 `(python_major, python_minor, abi_kind, platform_score)`；
   `abi_kind` 2=实现专属 ABI、1=abi3、0=py/none；平台分按 dep-logic
   `Platform.compatible_tags + ["any"]` 的优先级位次计算（越靠前分越高）。
2. 打包工具取评分最高者；同分时按 `artifact_id` 升序确定性兜底
   （本剧本的实际选件均无同分并列）。
3. 覆盖判定：采用件的 `artifact_id` 出现在补丁台账
   `verified_artifact_ids` 中即为 `patched`，否则 `unpatched`。
   文件名相似或同版本不构成覆盖延续。

## 剧本锁定的四个关键事实（断言 C02–C07）

- `T1-linux-x64-cp312-label`：两版 spec 逐字段相同、仅显示名由
  manylinux2014 旧文案改为 manylinux_2_17 规范文案；四个阶段都采用
  `ART-KR241-CP312-ML217`（同一文件）。
- `T2-linux-x64-cp312-glibc228`：平台基线 2.17 → 2.28 后，新件
  `ART-KR241-CP312-ML228-NEW` 评分 `(3,12,2,29)` 压过旧补丁件
  `ART-KR241-CP312-ML217` 的 `(3,12,2,18)`，但新件未登记补丁 →
  覆盖不延续；并行期旧规则下新件被平台序列排除。
- `T4-linux-x64-cp311-abi-scope`：`requires_python` 由 `>=3.10,<3.12`
  收窄为 `==3.11.*`，旧 ABI 件 `ART-KR241-CP310-OLDABI` 因版本区间
  无交集退出该目标支持范围；实际采用始终是 `ART-KR241-CP311-ML217`。
- `T3-linux-x64-cp310-legacyabi`：所有阶段（含旧清单回退）都采用
  `ART-KR241-CP310-OLDABI`，该件无补丁登记 → 回退后仍未覆盖，需单独复核。

## 给值班的回退产物

- `output/ROLLBACK_FOR_ONCALL.md`：分组手册
  （A 已恢复覆盖 / B 回退后仍未覆盖 / C 持续覆盖 / D 逐目标追溯 / E 断言清单）。
- `output/rollback-result.json`：机器可读回退结果，含每个目标的完整候选
  排序、标签依据、排除原因与分组。
- 复算只依赖旧清单 + 旧目标目录 + 台账，命令见上；C06 断言保证回退矩阵
  与“切换前”逐目标同文件、同评分。

## 主要输出

- `output/MIGRATION_REPLAY_REPORT.md`：完整迁移核对报告（结论速览、
  清单/目录差异、18 行三阶段采用矩阵、全部候选排序与排除原因、覆盖延续、
  回退分组、重放方法、断言证据）。
- `output/replay-matrix.json`：全量结构化结果。
- `output/selection-matrix.csv`：24 行采用矩阵（三阶段 + 回退 × 6 目标）。
- `output/candidate-ranking.csv`：全部兼容候选的排序与标签依据。
- `output/verification.json`：10 条断言及总体通过状态。
