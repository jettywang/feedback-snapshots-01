# Pipenv 扫描放行接入说明：退出状态之外的双事实判定

面向 CI 放行步骤（release gate）的接入文档。对应入口为 Pipenv 自带的
`pipenv check --scan`（Safety 新 `scan` 子命令路径），配套上层适配器与
最小进程替身演示位于 [`examples/scan_gate/`](../examples/scan_gate/)。

本文回答三个问题：

1. 从**当前实现**看，`pipenv check --scan` 在「依赖清单缺失」和「扫描工具
   成功退出但只返回部分记录」时，到底能表达什么；
2. 上层如何按**确知的依赖范围**（`Pipfile.lock`）核对结论，同时保留**工具
   自身状态**（退出码 / stderr / `report_meta`）；
3. 当「存在受影响条目」与「扫描覆盖不全」同时成立时，自动化上层如何**一次
   同时识别两个事实**，以及哪些分支仍然无法证明覆盖。

> 本文所有行为结论均由仓库当前代码（基线提交 `fafd20af`）与
> `examples/scan_gate/demo.py` 的 12 个离线场景实测得到；复现命令见
> [第 6 节](#6-最小进程替身演示)。

---

## 1. 结论速览

当前 scan 入口的退出码是**单比特透传**：扫描子进程真正启动后，
`pipenv/routines/scan.py:502` 直接 `sys.exit(exit_code)`，把 Safety 的退出码
原样交给 CI。它本身不做依赖范围核对、不判断覆盖完整性、也不产出结构化判定。

因此题目中的两个边界情形，当前实现的表达能力如下：

| 情形 | 当前入口的实际表现 | CI 只看退出码会得到什么 | 能否表达「有漏洞 + 覆盖不全」 |
|---|---|---|---|
| 有 `Pipfile`、**缺 `Pipfile.lock`** | PEP 508 检查通过后命中 `pipenv/routines/scan.py:384-385` 的 `if not project.lockfile.exists: return`，**裸返回、退出码 0，Safety 从未启动** | 绿色放行（假绿） | 不能；扫描根本没发生 |
| **缺 `Pipfile`** | `check_pep508_requirements` 在 `pipenv/routines/scan.py:163` `open(project.pipfile.location)` 抛 `FileNotFoundError`，未捕获，traceback 后退出码 1 | 非零，但语义是「入口崩溃」而非「发现漏洞」，且无结构化信息 | 不能 |
| Safety 未安装且拒绝安装 | `install_safety` 返回 `False`，`pipenv/routines/scan.py:414-416` 打印 `Vulnerability scanning aborted.` 后 `return`，退出码 0 | 绿色放行（假绿） | 不能 |
| Safety **rc=0 但只回部分记录** | 原样透传 rc=0；非 quiet 模式把 stdout 原文写出（`pipenv/routines/scan.py:498`），quiet 模式只用旧版 `report_meta.vulnerabilities_found` 形状解析（`pipenv/routines/scan.py:301-335`） | 绿色放行；部分记录与「干净全量」在退出码上不可区分 | **不能**；入口没有 coverage 轴，也不与 lock 范围对账 |

关键结构性断点：scan 路径在 `pipenv/routines/scan.py:408-409` 用
`pipenv requirements`（lock 派生）生成了确知依赖清单并写入临时文件，但
`build_safety_scan_options`（`pipenv/routines/scan.py:88-141`）虽然接收
`temp_requirements_path` 参数，**函数体从未使用它**——scan 子命令固定收到
`--target=.`（`pipenv/routines/scan.py:118`），实际 argv 为
`python -m safety --stage=cicd --key=... scan --output=json --target=.`
（演示中由替身 argv 日志实测，见 `examples/scan_gate/runs/S2-partial-with-findings/double-argv.log`）。
临时文件在 `finally` 中删除（`pipenv/routines/scan.py:503-510`），从未被
扫描器读取。也就是说，Pipenv 侧掌握的确知范围与 Safety scan 的实际扫描范围
之间没有任何回执绑定。

要让上层同时识别两个事实，需要在**入口之外**加一层薄适配：调用未改动的入口
并捕获全部输出，独立从 `Pipfile.lock` 建立确知范围 `K`，规范化报告记录、对账
已扫清单、保留工具状态，输出带两个独立轴的判定 JSON。参考实现即
`examples/scan_gate/scan_gate.py`，判定表见
[第 5 节](#5-上层可直接采用的判定表)与机器可读版
`examples/scan_gate/decision_table.json`。

---

## 2. 入口代码映射

```
pipenv check --scan --system --output json
└─ pipenv/cli/options.py:745-802   check 子解析器；--scan 定义在 791-800
└─ pipenv/cli/command.py:321-344   cmd_check(...)，scan=args.scan 在 343
└─ pipenv/routines/check.py:287-310
      if scan: from pipenv.routines.scan import do_scan; do_scan(...) ; return
└─ pipenv/routines/scan.py:do_scan (341-510)
   ├─ run_pep508_check / check_pep508_requirements   144-181（前置，可 sys.exit(1)）
   ├─ project.lockfile.exists 守卫                  384-385（缺失即 return 0）
   ├─ get_requirements                              184-203（sys.executable -m pipenv requirements）
   ├─ create_temp_requirements_file                206-221
   ├─ is_safety_installed / install_safety         224-279（拒绝安装 → False）
   ├─ build_safety_scan_options                    88-141（--target=.；temp_requirements_path 未用）
   ├─ run_safety_scan                              282-298（subprocess.run，返回 out/err/rc）
   ├─ 输出与退出                                    495-502（quiet 解析 / 原文透传；sys.exit(exit_code)）
   └─ finally 删除临时文件                          503-510
```

既有测试已经把当前退出语义钉死，改动核心入口会与它们冲突，因此本方案采用
**外层适配**而非修改入口：

- `tests/unit/test_scan_stderr.py`：参数化断言 `do_scan` 最终
  `SystemExit.code == safety_returncode`（含 rc=0 零漏洞、rc=64 有漏洞等），
  并锁定 stderr 透传条件。
- `tests/unit/test_safety_unavailable_exit.py`：锁定 safety 安装失败 / 安装后
  仍不可用时入口退出 1。

---

## 3. 两种边界情形的代码级确认

### 3.1 依赖清单缺失

Pipenv 的项目目录由 `pipenv/project.py:199-201` 在 `Project()` 初始化时
`os.chdir(self.pipfile.project_directory)`；`Pipfile.location` 在找不到
Pipfile 时回退为 `<cwd>/Pipfile`（`pipenv/utils/pipfile.py:587-608`），
`Lockfile.exists` 仅判断 `<Pipfile>.lock` 是否为文件
（`pipenv/utils/lockfile.py:88-95`）。

| 子情形 | 代码路径 | 进程结果 | 演示实证 |
|---|---|---|---|
| Pipfile 在、lock 不在 | `scan.py:381-382` PEP 508 通过 → `scan.py:384` 守卫 `return` | **rc=0，无 JSON、无 Safety 调用** | 场景 S10：`entry.stdout.txt` 只有 `Checking PEP 508 requirements.../Passed!`；记录目录无 `double-argv.log` |
| Pipfile 不在 | `scan.py:163` `open(location, encoding="utf-8-sig")` | 未捕获 `FileNotFoundError` → traceback → **rc=1** | 场景 S11：verdict 捕获 `ENTRY_CRASHED`，stderr 含 traceback |
| 父目录存在 Pipfile（monorepo） | `find_pipfile` 会向上查找（受 `PIPENV_MAX_DEPTH` 限制） | 可能定位到**上层**清单并在错误的作用域扫描 | 演示夹具放在 `$TMPDIR` 独立树以避免仓库根 `Pipfile` 干扰；真实 monorepo 应显式 `PIPENV_PIPFILE` 或 `--project-dir` |
| Safety 缺失且交互回答 n | `scan.py:413-416` | **rc=0**，输出 skipped/aborted 文案 | 场景 S12：适配器经 `--entry-input "n\n"` 复现，识别 `SAFETY_INSTALL_DECLINED` |
| Safety 安装失败 / 装后仍不可用 | `scan.py:272-276`、`scan.py:432-437` | rc=1 | 已有单测覆盖 |

注意：CI 中若以非交互方式运行且未传 `--auto-install`，rich `Confirm` 在 EOF
时会采用 `default=True` 尝试安装（演示 S12 显式喂入 `n` 才走到拒绝分支）。
因此「safety 缺失」在不同 CI 配置下可能表现为「尝试安装→网络失败→rc=1」或
「拒绝/跳过→rc=0」，上层不能假设单一形态。

### 3.2 工具成功退出但只返回部分记录

`do_scan` 对报告的全部处理只有两种模式（`scan.py:495-502`）：

- `quiet=True`：调用 `parse_safety_output`，它按**旧 `safety check` JSON 契约**
  读取 `report_meta.vulnerabilities_found` 与顶层 `vulnerabilities[]`，并直接
  用 `vuln['vulnerability_id']` 等键打印（`scan.py:323-332`）。JSON 解析失败
  只打印 `Failed to parse Safety output.`（`scan.py:337-338`），**不改变退出码**。
- `quiet=False`（CI 取结构化输出应选此模式并加 `--output json`）：
  `sys.stdout.write(output)` 原样透传 Safety stdout，随后按条件写 stderr，
  最后 `sys.exit(exit_code)`。

「部分记录」至少有四种互不相同的含义，入口对它们**一律不区分**：

1. **载荷截断/非法 JSON**：rc 仍为 0（演示 S7，替身输出截断 JSON）。
2. **报告只有受影响条目**：旧 `safety check --json` 的 `vulnerabilities` 列表
   天然只含漏洞包，不含「本次扫描过的全部包」清单；即使 rc=0、零漏洞，也无法
   证明 `K` 中每个包都被扫到（演示 S5）。
3. **已扫清单遗漏确知依赖**：Safety 3 `scan` 形态若返回依赖清单但只覆盖部分
   包（目标目录发现不全、分批返回截断、数据库查询部分失败），rc 可以是 0
   （演示 S2/S3）。
4. **计数与记录数不一致**：`report_meta.vulnerabilities_found=3` 但载荷只有 1
   条记录（演示 S6）。

此外，Pipenv 自身在非 quiet 模式会向 stdout 打印若干前缀行
（`Checking PEP 508 requirements...`、`Passed!`、
`Scanning Pipfile.lock packages...`、`Created temporary requirements file: ...`），
所以 `--output json` 的 stdout **不是纯 JSON**，上层解析需要做对象边界提取
（适配器 `extract_json_blob` 已处理：只接受延伸到流尾的完整 JSON 对象，避免把
截断报告中完整的嵌套 `report_meta` 误判为整份报告）。

### 3.3 工具自身状态必须保留

适配后的判定 JSON 把工具状态独立放在 `tool` 块，不与判定结论混叠：

- `tool.entry_exit_code`：Pipenv 入口进程退出码（CI 原本能拿到的那个）；
- `tool.tool_exit_code`：当且仅当成功提取到报告时，等于被透传的 Safety 退出码
  （`scan.py:502` 的同一值）；无报告时为 `null`，避免把包装器自身的崩溃码
  误标成工具状态；
- `tool.stderr_tail`：入口转发/自身产生的 stderr 尾部；
- `tool.report_meta`：Safety 自报元数据原样保留；
- `tool.report_parse_ok` / `report_parse_error`：报告可解析性。

演示中 S9（替身 rc=64 + 漏洞 + 部分清单）证明非零工具状态与双事实可以同时
落盘：`entry_rc=64` 与 `FINDINGS_PRESENT`、`COVERAGE_PARTIAL` 并存。

---

## 4. 上层接入说明（与入口代码对应）

### 4.1 推荐调用方式

CI 放行步骤不要直接只跑 `pipenv check --scan` 并判断 `$?`，而是调用适配器：

```sh
# 在仓库根（或用 --project-dir 指定检出目录）
python examples/scan_gate/scan_gate.py \
  --project-dir "$GITHUB_WORKSPACE" \
  --verdict-out scan-gate-verdict.json \
  --raw-dir scan-gate-raw \
  --policy strict
```

适配器内部执行的入口命令为：

```
<python> -m pipenv check --system --scan --output json
```

- 用 `--output json` 而非 `-q`：后者会让 Pipenv 用旧 schema 解析并吞掉原始
  记录（`scan.py:495-496`），上层拿不到完整报告。
- 默认带 `--system`，面向「CI 镜像解释器中已安装 pipenv 与 safety」的容器/
  Runner 场景（与 `docs/security.md` 的 Docker/CI 示例一致）。若作业先
  `pipenv install --dev` 并准备了项目虚拟环境，改用 `--no-system`，让
  `project_python(system=False)` 解析项目 venv。
- 建议在 CI 镜像中**预装 `safety>=3`**（或允许入口 `--auto-install`），避免
  交互式安装提示；即便跳过，适配器也会以 `SAFETY_INSTALL_DECLINED`  fail-closed。
- 适配器仅用标准库；它不修改 Pipenv 源码，也不改变入口退出语义。strict 策略下
  适配器自身退出 `0=放行 / 1=拦截`；`--policy advisory` 只产出判定、始终退出 0，
  供观测期使用。

### 4.2 判定 JSON 契约（上层直接消费）

`scan-gate-verdict.json` 顶层结构：

```json
{
  "schema": "pipenv-scan-gate/1",
  "entry": {"argv": ["...", "-m", "pipenv", "check", "--system", "--scan", "--output", "json"], "cwd": "..."},
  "scope": {
    "status": "known | missing_lockfile | missing_pipfile | unreadable",
    "source": "Pipfile.lock",
    "known_names": ["certifi", "django", "flask", "requests", "urllib3"],
    "packages": [{"name": "django", "canonical": "django", "version": "4.2.16"}]
  },
  "tool": {
    "entry_exit_code": 0,
    "tool_exit_code": 0,
    "stderr_tail": "...",
    "report_meta": {"vulnerabilities_found": 1, "scan_status": "partial", "...": "..."},
    "report_parse_ok": true
  },
  "findings": {
    "status": "present | absent | unknown",
    "has_findings": true,
    "record_count": 1,
    "meta_vulnerabilities_found": 1,
    "counts_consistent": true,
    "records": [{"id": "PYSEC-...", "package": "django", "package_canonical": "django",
                 "version": "4.2.16", "spec": ">=4.2,<4.2.17", "in_known_scope": true}]
  },
  "coverage": {
    "status": "complete | partial | unprovable | not_run",
    "basis": "scan_results.dependencies | report-has-no-scanned-inventory | no-report | ...",
    "scanned_names": ["flask", "requests"],
    "missing_names": ["certifi", "django", "urllib3"],
    "extra_names": [],
    "reasons": ["..."]
  },
  "gate": {
    "decision": "pass | block",
    "reason_codes": ["FINDINGS_PRESENT", "COVERAGE_PARTIAL"],
    "axes": {"findings": "present", "coverage": "partial", "tool_exit": 0, "scope": "known"}
  }
}
```

两个事实是**互相独立的轴**：`findings.has_findings` 与
`coverage.status != "complete"` 可以同时为真；`gate.reason_codes` 是稳定
机器令牌，CI 可据此分别发注解、路由审批或阻断。例如 GitHub Actions 中：

```yaml
- name: Security scan gate (scope-aware dual-axis)
  run: |
    python examples/scan_gate/scan_gate.py \
      --project-dir "$GITHUB_WORKSPACE" \
      --verdict-out scan-gate-verdict.json \
      --raw-dir scan-gate-raw \
      --policy strict
  continue-on-error: true
  id: gate
- name: Summarise dual facts
  if: always()
  run: |
    python - <<'PY'
    import json, os
    v = json.load(open("scan-gate-verdict.json"))
    g = v["gate"]
    print("decision:", g["decision"], "codes:", ",".join(g["reason_codes"]))
    print("findings:", v["findings"]["status"], "| coverage:", v["coverage"]["status"])
    if v["coverage"].get("missing_names"):
        print("uncovered known packages:", ", ".join(v["coverage"]["missing_names"]))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(f"## Scan gate: {g['decision']}\n\n"
               f"- findings: `{v['findings']['status']}` ({v['findings']['record_count']} records)\n"
               f"- coverage: `{v['coverage']['status']}`\n"
               f"- reason codes: `{', '.join(g['reason_codes'])}`\n")
    PY
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: scan-gate-evidence
    path: |
      scan-gate-verdict.json
      scan-gate-raw/
```

若希望放行步骤仍以退出码为准，直接让适配器步骤失败即可（strict 下 block 返回 1）；
`continue-on-error` + 摘要片段用于需要在 PR 上同时展示两类事实的场景。

### 4.3 与既有 CI 文档的关系

`docs/security.md:252-253` 的示例仍是裸 `pipenv check --scan`。该用法适合
人工查看；作为**放行门禁**，应替换为 4.1 的适配器调用（或在 Pipenv 核心未来
提供结构化 gate 输出后直接消费）。`docs/cli.md:285-298` 对 `--scan` 的定位
（Safety 新 scan，过渡期使用）保持不变。

---

## 5. 上层可直接采用的判定表

下表与 `examples/scan_gate/decision_table.json`、演示运行时打印的表格一致，
可直接编码为 CI 规则。判定优先级：清单/入口状态 → 报告可解析性 → 工具退出码
→ findings 轴 → coverage 轴；所有命中的原因码**并集**输出，因此双事实不会
互相覆盖。

| ID | 场景 | 当前入口退出码 | 工具自身状态 | 按确知范围 K 核对 | findings | coverage | strict 判定 / 原因码 | CI 动作 | 覆盖可证明？ |
|---|---|---|---|---|---|---|---|---|---|
| T1 | 清单齐全；rc0；报告枚举全部 K；无漏洞 | 0（透传） | rc=0 + meta 完整 | 已扫清单 == K | absent | complete | **PASS** `SCOPE_COMPLETE_CLEAN` | 放行 | 能（以报告全量清单为前提） |
| T2 | 有 Pipfile 无 Pipfile.lock | **0（`scan.py:384` 裸 return）** | 工具未调用 | K 无法建立 | unknown | not_run | BLOCK `MANIFEST_LOCKFILE_MISSING` `SCAN_NOT_INVOKED` `REPORT_MISSING` | 拦截；先 `pipenv lock` / `pipenv verify` | 否：未扫描 |
| T3 | 缺 Pipfile | 1（未捕获 traceback） | 工具未调用；traceback 保留 | K 无法建立 | unknown | not_run | BLOCK `MANIFEST_PIPFILE_MISSING` `SCAN_NOT_INVOKED` `ENTRY_CRASHED` `REPORT_MISSING` | 拦截；修检出/清单 | 否 |
| T4 | rc0 部分记录：有漏洞且已扫清单缺包 | 0（纯透传） | rc=0 + `report_meta` 保留 | 漏洞包 ∈ K；S ⊊ K | **present** | **partial** | BLOCK `FINDINGS_PRESENT` + `COVERAGE_PARTIAL` | 拦截；双码同报；点名缺失包；重扫 | 部分：缺失包已点名，其余未知 |
| T5 | rc0 部分清单、零漏洞 | 0 | rc=0 | S ⊊ K | absent | partial | BLOCK `COVERAGE_PARTIAL` | strict 拦截（覆盖缺口本身） | 部分 |
| T6 | rc0 仅返回漏洞列表（旧 check 形态，无已扫清单） | 0 | rc=0 + meta 计数保留 | 漏洞包可核对 ∈ K；已扫集未知 | present/absent | unprovable | BLOCK `COVERAGE_UNPROVABLE`（有漏洞再加 `FINDINGS_PRESENT`） | strict 拦截或转人工复核并带覆盖不可证信号 | **否：报告不含全量已扫包** |
| T7 | meta 计数 > 实际记录数（记录级截断） | 0 | rc=0 + meta 计数 | 清单可能与 K 一致 | present | complete（清单）但记录不完整 | BLOCK `FINDINGS_PRESENT` + `REPORT_RECORDS_PARTIAL` | 拦截并要求干净重扫 | 清单覆盖可证；记录完整性不可证 |
| T8 | 工具非零且带报告（如 Safety 发现漏洞 rc=64/1） | 透传工具码 | rc/stderr 原样保留 | 按 schema 对账 | present | complete/partial/unprovable | BLOCK `TOOL_NONZERO_EXIT` + `FINDINGS_PRESENT`（+coverage 码） | 拦截；报告保留工具状态 | 取决于报告 schema |
| T9 | 工具非零、无报告（认证/网络/库故障） | 透传或包装器 1 | rc + stderr 保留 | 无法核对 | unknown | unprovable | BLOCK `TOOL_NONZERO_EXIT` + `REPORT_MISSING` | 拦截；上传日志；不得视为干净 | 否 |
| T10 | rc0 但 stdout 截断/非法 JSON | 0 | rc=0；原始流可落盘 | 无法核对 | unknown | unprovable | BLOCK `REPORT_UNPARSEABLE` | 拦截；重扫；保留原始流 | 否 |
| T11 | safety 缺失且拒绝安装（或跳过） | **0（`scan.py:416` return）** | 工具未运行；跳过文案保留 | K 已知但无报告 | unknown | not_run | BLOCK `SAFETY_INSTALL_DECLINED` `SCAN_NOT_INVOKED` `REPORT_MISSING` | 镜像预装 safety 或 `--auto-install`；fail-closed | 否 |

策略开关：`--policy strict`（默认，推荐放行门禁）对表中所有 BLOCK 行返回 1；
`--policy advisory` 只产出 verdict 供观测/评分，退出码恒 0。若组织只想把
「确有受影响条目」作为硬阻断、把覆盖不可证作为人工队列，可直接消费
`gate.reason_codes` 自行组合，而不必使用适配器退出码。

---

## 6. 最小进程替身演示

### 6.1 组成

- `examples/scan_gate/fake_safety/safety/`：最小 Safety 进程替身（纯标准库）。
  它被放在 `PYTHONPATH` 上，使未修改的入口执行 `python -m safety ...` 时命中
  替身；它回答 `safety --help` 安装探针、记录每次 argv/cwd 到日志，并按
  `SCAN_DOUBLE_SCENARIO` 返回受控报告/退出码。
- `examples/scan_gate/demo.py`：在 `$TMPDIR/pipenv-scan-gate-demo/` 生成含 5
  个固定版本包的 `Pipfile`/`Pipfile.lock`（确知范围 K），对 12 个场景依次
  运行真实入口链 + 适配器，断言双轴、原因码、入口退出码与替身调用事实。
- 证据目录 `examples/scan_gate/runs/<场景>/`：`verdict.json`、
  `entry.stdout.txt`、`entry.stderr.txt`、`double-argv.log`、适配器输出；
  汇总见 `examples/scan_gate/runs/DEMO_SUMMARY.json`；完整转录见
  `examples/scan_gate/demo-output.txt`。

### 6.2 复现

```sh
# 仓库根目录；使用仓库自带 .venv（已可编辑安装 pipenv，无需网络、无需真 safety）
.venv/bin/python examples/scan_gate/demo.py
# 期望末尾：ALL 12 SCENARIOS PASSED — dual-axis verdict verified.
```

分类器另有 15 个纯函数单测：

```sh
.venv/bin/python -m pytest -q -o addopts= tests/unit/test_scan_gate_adapter.py
# 与既有 scan 测试合计：29 passed
```

> 沙箱/受限环境注记：本演示在本机 Seatbelt 沙箱内运行时，`HOME` 指向不可写的
> `claude-home`，而 `get_requirements` 会无条件先构造
> `project_python(project, system=False)`（`pipenv/routines/scan.py:186`），
> venv 定位会尝试创建 `WORKON_HOME` 而 `PermissionError`。`demo.py` 因此为子进程
> 设置可写的 `WORKON_HOME=$TMPDIR/.../workon-home` 与 `VIRTUAL_ENV=<repo>/.venv`。
> 正常 CI 容器中 `HOME` 可写，无需此处理；这也提示 `scan.py:186` 的 `_cmd`
> 在默认 `pipenv requirements` 分支并未使用却会提前触发 venv 解析，是一个可
> 后续收紧的健壮性点。

### 6.3 实测结果（本轮运行）

| 场景 | 入口 rc | findings | coverage | gate | 原因码 |
|---|---|---|---|---|---|
| S1 全量干净 | 0 | absent | complete | pass | `SCOPE_COMPLETE_CLEAN` |
| S2 部分记录+有漏洞 | 0 | present | partial | block | `FINDINGS_PRESENT, COVERAGE_PARTIAL` |
| S3 部分清单零漏洞 | 0 | absent | partial | block | `COVERAGE_PARTIAL` |
| S4 旧形态仅漏洞记录 | 0 | present | unprovable | block | `FINDINGS_PRESENT, COVERAGE_UNPROVABLE` |
| S5 旧形态零漏洞无清单 | 0 | absent | unprovable | block | `COVERAGE_UNPROVABLE` |
| S6 meta 计数 3 实回 1 | 0 | present | complete | block | `FINDINGS_PRESENT, REPORT_RECORDS_PARTIAL` |
| S7 截断 JSON | 0 | unknown | unprovable | block | `REPORT_UNPARSEABLE` |
| S8 工具错误无报告 | 1 | unknown | unprovable | block | `REPORT_MISSING, TOOL_NONZERO_EXIT` |
| S9 rc=64+漏洞+部分清单 | 64 | present | partial | block | `TOOL_NONZERO_EXIT, FINDINGS_PRESENT, COVERAGE_PARTIAL` |
| S10 缺 Pipfile.lock | **0** | unknown | not_run | block | `MANIFEST_LOCKFILE_MISSING, SCAN_NOT_INVOKED, REPORT_MISSING` |
| S11 缺 Pipfile | 1 | unknown | not_run | block | `MANIFEST_PIPFILE_MISSING, SCAN_NOT_INVOKED, ENTRY_CRASHED, REPORT_MISSING` |
| S12 拒绝安装 safety | **0** | unknown | not_run | block | `SAFETY_INSTALL_DECLINED, SCAN_NOT_INVOKED, REPORT_MISSING` |

头条场景 S2 的关键证据：

- 替身记录的真实 argv（`runs/S2-partial-with-findings/double-argv.log`）：
  先 `["--help"]` 探针，再
  `["--stage=cicd", "--key=dummy-key", "scan", "--output=json", "--target=."]`
  ——没有 `--file`，证明 lock 派生临时清单未进入扫描命令。
- 入口原始 stdout（`runs/S2-partial-with-findings/entry.stdout.txt`）先是 4 行
  Pipenv 前缀，随后是替身 JSON：`report_meta.vulnerabilities_found=1`、
  `scan_status="partial"`、`scanned_packages=2/expected_packages=5`，
  `scan_results.dependencies` 仅含 `flask/requests`，漏洞记录指向
  `django 4.2.16`。
- 适配器 verdict 同时给出 `findings.status=present`（记录 `in_known_scope=true`）
  与 `coverage.status=partial`、`missing_names=[certifi, django, urllib3]`，
  `gate.reason_codes=["FINDINGS_PRESENT","COVERAGE_PARTIAL"]`。

这正是题目要求的「两个事实同时被自动化上层识别」，而裸入口退出码只有 0。

---

## 7. 仍无法证明覆盖的分支（显式标注）

即使采用适配器，以下分支的覆盖**仍不能被证明**，判定表已将它们标为
`unprovable` / `not_run` 并默认 fail-closed；上层不应把这些分支解读为「干净」：

1. **报告 schema 不含全量已扫清单**：旧 `safety check --json`（以及任何只列
   漏洞的输出）没有「本次扫描的全部包」枚举，`coverage` 只能是 `unprovable`。
   适配器的候选键映射（`scan_results.dependencies`、`dependencies`、
   `report_meta.scanned*` 等）需在目标环境用**真实 Safety 版本**的一份
   `safety scan --output json` 留存夹具校准；本演示的双形态是契约替身，不代表
   真实 Safety 字段名已核实（沙箱网络禁止访问 PyPI，未能安装真实 safety）。
2. **扫描范围与确知范围的绑定是单向对账而非工具回执**：scan 路径不接收
   lock 派生的 `--file`（第 3.3 节），Safety 按 `--target=.` 自行发现
   `Pipfile`/`Pipfile.lock`/`requirements.txt`/已装环境。适配器能证明
   「报告枚举的清单 == `Pipfile.lock` K」，但无法证明工具确实解析了目标树下
   所有应扫清单（monorepo 多清单、嵌套项目、editable、`--categories` 选择的
   类别、`--use-installed` 的环境范围都可能与 K 不同）。
3. **清单枚举自身可能被工具截断**：报告列出了与 K 等长的清单，仍可能是工具
   漏掉个别文件/包后恰好……（等长但不同名会被集合对账抓到；同名但版本/来源
   不符目前只做规范名比较，版本级对账仅在清单带版本时输出信息，未作为阻断
   条件）。工具侧的逐项错误/超时信号在不同 Safety 版本中字段不统一，适配器
   只识别常见的 `scan_status/partial/errors` 信号并原样保留 `report_meta`。
4. **工具自身状态异常但退出码为 0**：如免费库/`--key=dummy-key` 的 cicd
   stage（`scan.py:129-131`）、公告 URL、网络降级等可能产生部分结果与
   warning；stderr 在非 quiet 模式会透传（`scan.py:499-500`），但入口不把
   warning 升级为失败，适配器只能保留与启发式标记。
5. **前置检查失败/跳过**：PEP 508 marker 不匹配（`scan.py:177-179`）、
   Pepfile 编码/解析错误、临时文件创建失败（`scan.py:218-221`）、safety
   安装失败等路径在扫描前退出；这些分支没有覆盖可言。
6. **`--ignore` 在 scan 模式不接线**：`scan.py:486-490` 仅提示 scan 命令需
   policy file；忽略项可能改变「受影响条目」集合，接入时应通过
   `--policy-file` 并在 verdict 中记录所用策略，避免把被忽略的漏洞当成
   「未发现」。
7. **适配器是外层契约，不是入口能力**：不接入适配器（或等价的上层解析）时，
   CI 仍然只能消费一个退出比特，T2/T4/T5/T6/T10/T11 的假绿/双事实问题依旧存在。

长期根治方向（可选的 Pipenv 核心加固，超出本次接入范围）：让 scan 路径把
lock 派生 requirements 以 `--file`/显式目标传给 Safety（或在 wrapper 内做
K↔报告对账），并提供 `--gate-json` 结构化输出（同时含
`tool_exit_code`、`findings`、`coverage_complete`、`missing_scanned`），
使放行步骤无需外挂适配器即可获得双事实。本次交付的适配器与判定表可作为该
核心契约的参考实现与回归夹具。

---

## 8. 落地清单

1. CI 镜像预装 `pipenv` 与 `safety>=3`（或固定使用仓库 `.venv` 等价环境）。
2. 放行步骤改用 `examples/scan_gate/scan_gate.py --project-dir <检出根> --policy strict`，
   上传 `scan-gate-verdict.json` 与 `--raw-dir` 原始流作为证据。
3. 上层按 `gate.reason_codes` 决策：`FINDINGS_PRESENT` 与
   `COVERAGE_PARTIAL/COVERAGE_UNPROVABLE/NOT_RUN` 是两个独立信号，应分别
   展示/路由；strict 下任一 BLOCK 码即阻断。
4. 用 `examples/scan_gate/demo.py` 在接入环境跑一次离线替身演示，确认适配器
   版本与 Python 版本兼容。
5. 接入真实 Safety 后，录制一份真实 `safety scan --output json` 夹具，校准
   `extract_scanned_inventory` 的字段映射，并把该夹具加入
   `tests/unit/test_scan_gate_adapter.py` 的参数化用例。
6. 对 T6/T11 等 `unprovable/not_run` 分支制定组织策略（默认 fail-closed；
   观测期可用 `--policy advisory` 积累数据）。
