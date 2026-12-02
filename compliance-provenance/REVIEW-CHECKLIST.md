# 审核核对说明：wheel 安装元数据的写入来源与批准出处

本说明面向合规审核者：所有结论都可以对照**落盘内容**逐条复核，不依赖对实现的信任。
示例是一个小型普通 wheel（`compliance_demo 1.0.0`，纯 Python、`py3-none-any`）加
**一项调用方本地元数据**（`demo/deployment-approval.json`，部署批准 `DEP-2026-0777`）。
wheel 自身还带一份发行方批准侧车（`compliance/release-approval.json`，发布批准
`REL-2026-0042`），用于演示“两边同时声明同一用途”时的归属与适用范围。

## 1. 可重复示例（一条命令）

```sh
cd compliance-provenance
bash demo/run_demo.sh
```

脚本依次：纯标准库确定性构建 wheel → 用 `wheel_provenance` 后端（基于公共
`installer` 1.1.0）安装到独立前缀 `out/installed/` → 运行独立验证器 →
`importlib.metadata` 普通核查与冒烟 → 执行生成的控制台脚本 → 输出落盘清单。
成功标志是验证段最后一行：

```text
RESULT: ALL CHECKS PASSED
```

本次实测日志保存在 `out/logs/`（`build.log`、`install.log`、`verify.log`、`files.txt`）。
若不使用仓库自带 `.venv`，可 `pip install installer` 后用 `PYTHON=python3 bash demo/run_demo.sh`。

只跑审核验证（安装结果已存在时）：

```sh
cd compliance-provenance
PYTHONPATH=$PWD ../.venv/bin/python -m wheel_provenance.cli verify \
  --target out/installed \
  --wheel  out/dist/compliance_demo-1.0.0-py3-none-any.whl \
  --caller-metadata demo/deployment-approval.json
# 机器可读报告：加 --json；全部通过退出码 0，发现不一致退出码 1
```

## 2. 落盘结构（本次实测，13 个文件，与 RECORD 精确一致）

安装前缀 `out/installed/`：

```text
bin/compliance-demo                                                          # 安装器生成的启动脚本
lib/python3.12/site-packages/compliance_demo/__init__.py                     # 发行方包代码
lib/python3.12/site-packages/compliance_demo/__main__.py                    # 发行方包代码
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/METADATA        # 发行方核心元数据（原文）
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/WHEEL           # 发行方 wheel 元数据
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/RECORD         # 部署程序重建的 PEP 376 记录
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/top_level.txt  # 发行方
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/entry_points.txt# 发行方
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/compliance/release-approval.json
                                                                             # 发行方批准出处（wheel 内）
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/INSTALLER       # 部署程序写入：安装器身份
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/REQUESTED      # 部署程序写入：显式安装标记（0 字节）
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/direct_url.json# 部署程序写入：PEP 610 来源
lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/provenance/deployment-provenance.json
                                                                             # 部署程序写入：归属清单+双批准裁决
```

## 3. 逐条核对表

下文手工命令统一使用这两个变量（在 `compliance-provenance/` 目录下执行）：

```sh
WHL=out/dist/compliance_demo-1.0.0-py3-none-any.whl
DI=out/installed/lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info
```

| # | 核对项 | 落盘/证据位置 | 期望与复核命令 |
|---|--------|---------------|----------------|
| A1 | wheel 是合规普通 wheel，文件名可解析 | `out/dist/compliance_demo-1.0.0-py3-none-any.whl` | 构建日志 `out/logs/build.log` 中 wheel sha256 为 `e456c6bf40e58aecf6925474d013ff7dfe6ff594b8f4482f4c6639700347ac27`（构建器固定时间戳，重复构建哈希不变） |
| A2 | wheel 自带 RECORD 与包内字节一致 | wheel 内 `*.dist-info/RECORD` | 后端安装前自动执行 `WheelFile.validate_record(validate_contents=True)`；被篡改的 wheel 会被拒绝（测试 `test_wheel_record_tampering_is_rejected`） |
| A3 | 发行方字节原样落盘、未被部署程序改写 | 安装树各发行方文件 vs wheel 内同名条目 | 验证器 `wheel-byte-parity: all 7 publisher RECORD rows match the installed RECORD`。手工比对：`unzip -p "$WHL" compliance_demo-1.0.0.dist-info/METADATA \| shasum -a 256` 与 `shasum -a 256 "$DI/METADATA"` 输出相同 |
| A4 | 发行方核心元数据保持原文（含其批准引用） | `…/compliance_demo-1.0.0.dist-info/METADATA` | `grep -E '^(Name|Version|X-Publisher-Approval)' "$DI/METADATA"` 应见 `Name: compliance_demo`、`Version: 1.0.0`、`X-Publisher-Approval-Id: REL-2026-0042`；该文件字节与 wheel 内一致（测试断言） |
| A5 | 发行方批准出处可追溯且范围为“制品” | `…/dist-info/compliance/release-approval.json` | `approval_id=REL-2026-0042`、`approver=release-board@example.com`、`approval_reference=https://approval.example/rel/REL-2026-0042`、`scope=artifact`、`scope_target=compliance_demo==1.0.0`；其哈希在 wheel RECORD 与安装版 RECORD 中一致 |
| B1 | 安装器身份由部署程序写入 | `…/dist-info/INSTALLER` | 内容恰为 `wheel-provenance-backend`（25 字节含换行）。对照公共行为：本机 pip 安装的包该文件为 `pip`/`conda`，uv 为 `uv`——该文件永远是“安装者”署名，不属于 wheel |
| B2 | 显式安装标记 | `…/dist-info/REQUESTED` | 存在且为 0 字节（空文件 sha256 恒为 `47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU`），与 pip/uv 实测一致 |
| B3 | wheel 写入来源（PEP 610） | `…/dist-info/direct_url.json` | JSON 含 `"url":"file://<本工作区绝对路径>/out/dist/compliance_demo-1.0.0-py3-none-any.whl"` 与 `"dir_info":{}`；路径即后端实际接收的 wheel |
| B4 | 归属与裁决清单落盘且自描述 | `…/dist-info/provenance/deployment-provenance.json` | `schema="wheel-deployment-provenance/1"`；含 `backend`（名称/版本/`installer` 1.1.0/Python）、`source_wheel.sha256`（与 wheel 文件实测一致）、`publisher`、`deployer`、`overlaps`、`attribution`、`rules` |
| C1 | 最终 RECORD 可用于普通安装核查 | `…/dist-info/RECORD` | 验证器 `record-integrity: all 12 RECORD rows match bytes on disk`（RECORD 自身空哈希行不计）；每行 sha256/size 均按 PEP 376 重算 |
| C2 | 磁盘树与 RECORD 精确对齐 | `out/installed/` 全树 | `tree-coverage: prefix tree contains exactly the 13 RECORD-tracked files`；无 RECORD 外文件（演示冒烟设置 `PYTHONDONTWRITEBYTECODE=1`，故无 `__pycache__`） |
| C3 | 归属策略与 RECORD 互相连接 | manifest `attribution` 13 条 | `attribution-join: 13 attribution entries all join to RECORD rows`；每条标注 `origin`（`publisher-wheel`/`deployment-caller`/`installer-generated`/`record-self`）与写入者 |
| C4 | 标准工具仍可读取元数据 | `importlib.metadata` | 验证器 `standard-metadata` PASS；demo 步骤 4 打印 `importlib.metadata Name/Version: compliance_demo 1.0.0`、`INSTALLER: 'wheel-provenance-backend'`，并能 `read_text("provenance/deployment-provenance.json")` |
| C5 | 发行方声明的入口点可用 | `out/installed/bin/compliance-demo` | 可执行启动器由 installer 依据 wheel 的 `entry_points.txt` 生成；demo 步骤 5 输出 `compliance_demo 1.0.0 says hello, reviewer.`；RECORD 中其行为跨 scheme 相对路径 `../../../bin/compliance-demo` |
| D1 | 发行方批准被独立记录 | manifest `publisher.claims[0]` | `origin=publisher-wheel`、`identifier=REL-2026-0042`、`scope=artifact`、`source_file=compliance_demo-1.0.0.dist-info/compliance/release-approval.json` |
| D2 | 部署方声明确来自调用方那一项元数据 | manifest `deployer.declaration` vs `demo/deployment-approval.json` | 三字段 `approval_id/approver/approval_reference` 逐字一致；验证器 `approval-provenance: manifest deployer approval exactly matches caller metadata item 'deployment-approval.json'` |
| D3 | 同一用途双声明有明确归属与适用范围 | manifest `overlaps[0]` | `purpose=approval`、`rule=distinct-scope-coexistence`、`artifact_authority=REL-2026-0042`、`deployment_authority=DEP-2026-0777`；`resolution` 文本说明：发行方批准约束 wheel 制品字节（RECORD 哈希绑定），部署批准约束本次安装事件；两者并存、互不覆盖、缺一不可 |
| D4 | 后端不会让部署元数据顶替发行方文件 | 代码守卫 + 测试 | 若调用方元数据键与 wheel 内 `dist-info` 文件同名（如 wheel 自带 `INSTALLER`），安装前抛 `AttributionError`（测试 `test_caller_cannot_shadow_publisher_dist_info_file`） |
| D5 | 审核工具本身能发现篡改 | 负向演练（见下） | 篡改已安装模块后 `verify` 退出码 1 并报 `[FAIL] record-integrity ... hash/size mismatch compliance_demo/__init__.py` |

D2 的独立手工比对（不经过验证器）：

```sh
cd compliance-provenance
PY=../.venv/bin/python
DI=out/installed/lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info
$PY - <<'PY'
import json
caller = json.load(open("demo/deployment-approval.json"))
manifest = json.load(open(
    "out/installed/lib/python3.12/site-packages/compliance_demo-1.0.0.dist-info/"
    "provenance/deployment-provenance.json"))
dep = manifest["deployer"]["declaration"]
for key in ("approval_id", "approver", "approval_reference"):
    assert dep[key] == caller[key], key
overlap = manifest["overlaps"][0]
print("caller approval :", caller["approval_id"], caller["approval_reference"])
print("manifest deploy :", dep["approval_id"], dep["approval_reference"])
print("overlap rule    :", overlap["rule"])
print("artifact authority  :", overlap["artifact_authority"])
print("deployment authority:", overlap["deployment_authority"])
PY
```

D5 负向演练（在副本上做，不破坏示例产物）：

```sh
NEG=$(mktemp -d)/neg; cp -R out/installed "$NEG"
echo '# reviewer tamper' >> "$NEG/lib/python3.12/site-packages/compliance_demo/__init__.py"
PYTHONPATH=$PWD ../.venv/bin/python -m wheel_provenance.cli verify \
  --target "$NEG" \
  --wheel out/dist/compliance_demo-1.0.0-py3-none-any.whl \
  --caller-metadata demo/deployment-approval.json
# 预期：退出码 1，输出 [FAIL] record-integrity ... mismatch
```

## 4. 自动化测试

```sh
cd <仓库根>
.venv/bin/python -m pytest compliance-provenance/tests -q
# 6 passed：端到端归属与验证、wheel 篡改拒绝、同名碰撞守卫、
# 同 scope 冲突裁决/佐证、调用方批准字段缺失、CLI 验证退出码
```

## 5. 审核结论口径

- **归发行方**：wheel 内全部内容——`METADATA`、`WHEEL`、wheel `RECORD`、
  `entry_points.txt`、`top_level.txt`、许可证、包代码/数据，以及发行方自己嵌入的
  批准/合规侧车；其真实性由 wheel RECORD 哈希（可选签名 `RECORD.p7s`/`RECORD.jws`）绑定。
- **归部署程序（本后端代表应用）**：`INSTALLER`、`REQUESTED`、`direct_url.json`、
  `provenance/deployment-provenance.json` 以及由 `entry_points.txt` 生成的控制台脚本；
  它们在安装时写入并进入重建后的 RECORD，哈希可核查。
- **调用方附加元数据**：内容所有权属于调用系统（审批/变更平台），后端只负责
  原样纳入 manifest 的 `deployer.declaration` 并保证落盘与 RECORD 覆盖；
  当它与发行方声明同用途时，按 manifest 的 scope/rule 裁决，不混写、不覆盖。
