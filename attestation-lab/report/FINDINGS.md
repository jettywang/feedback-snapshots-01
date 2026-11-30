# in-toto Link 运行环境 vs 实际进程：对证实验报告

同一项目的两条受保护构建，均从项目根目录 `attestation-lab/project/` 启动记录器：

- **build-a-direct（直接）**：记录器直接执行 `python build_step.py alpha beta`。
- **build-b-wrapper（包装器）**：记录器执行 `bash wrapper_set_workdir.sh alpha beta`，
  包装器先 `cd project/subpkg` 再 `exec` 同一个 `build_step.py`。

每条构建各产出两份记录：真实签名的 in-toto Link（`runlib.in_toto_run`，
`record_environment=True`）与替身 runner 的 Link + 外部观察器记录。
原始证据见 `attestation-lab/out/`，自动判定见 `crosscheck-report.json`。

替身 Link 与真实 Link 的字段集合、`command`、`environment`、`byproducts` 键结构、
返回码及产物路径逐项一致；两份 `stdout` 仅在 PID 与采样时间上不同——这是两次独立
进程的必然动态差异，也说明 Link 不固化进程身份与时刻（无时间戳字段）。

## 1. in-toto 实际写了什么（源码事实）

- Link 模式只定义 7 个字段：`_type name materials products command byproducts environment`
  （`in_toto/models/link.py:84-90`），**没有任何时间戳字段**。
- 环境记录仅一处：`environment["workdir"] = os.getcwd().replace("\\", "/")`
  （`in_toto/runlib.py:575-577`，record 路径同样在 `:748-750`）。
  该值取自**记录器父进程**，且在子进程执行**结束之后**才采样。
- `Link.environment` 的 docstring 举了 `variables / filesystem / workdir` 三个例子
  （`in_toto/models/link.py:73-80`），但实现从不写前两个；全仓库无 `os.environ`
  写入 Link 的路径。CLI `in-toto-run` 根本不暴露 `record_environment`
  （`in_toto/in_toto_run.py:294-310` 未传该参），默认 `False`，即默认环境为空。
- `verifylib` 从不校验 `environment`；`command` 仅做"弱保证"对齐，元素相等才比对，
  且官方注明 functionary 可轻易 alias 命令（`in_toto/verifylib.py:561-585`）。

## 2. Link 与实际进程能对证的地方

| 对证点 | Link 侧来源 | 实际进程侧证据 | 直接构建 | 包装器构建 |
|---|---|---|---|---|
| `command` | 父进程提交给 `subprocess` 的 argv 列表 | 观察器 `spawn.argv_used_at_spawn` | MATCH | MATCH |
| `environment.workdir` | 父进程 `os.getcwd()`，子进程退出后采样 | 子进程自报 `APP_CWD` + 外部 `lsof` 读 cwd | MATCH（外部未及佐证） | **MISMATCH，且经 lsof 外部佐证** |
| `byproducts.return-value` | 父进程 `wait()` 得到的退出码 | 操作系统等待状态 | MATCH | MATCH |
| `materials/products` | 执行前后对文件系统的 SHA256 哈希 | 产物落点路径 | MATCH | MATCH（产物落在 `subpkg/`，反向暴露真实 cwd） |
| 时间 | Link 内**不存在** | 观察器 `sampling_timeline`（UTC + monotonic） | BOUNDARY | BOUNDARY |

关键分歧（包装器构建）：两条 Link 的 `environment.workdir` 都等于
`.../attestation-lab/project`，但包装器把**子进程**移到了
`.../project/subpkg`。外部 `lsof -p <pid> -a -d cwd` 在子进程存活期读到的真实
cwd 是 `subpkg`，与 Link 字段冲突；同时产物哈希路径出现 `subpkg/build-output.txt`，
从文件系统独立印证了这一点。父进程自身从未 chdir，故其 `getcwd()` 始终是 project。

## 3. 审核允许的环境字段、命令约束、采样时间

**审核允许进入公开 Link 的环境字段（`config/disclosure.json`）**
- `link_environment.allowed_keys = ["workdir"]`；`variables/filesystem/hostname`
  及任何含 `secret/token/key/password` 的键一律拒绝。实测两条 Link 的环境键集合
  都是 `{workdir}`，`unauthorized_keys` 为空。
- 环境变量：只允许发布 `PATH / LAB_BUILD_ID / LAB_PUBLIC_FLAG`；
  `LAB_SECRET_TOKEN` 等只在 spawn 时保留**键名**，值由子进程自审脱敏为
  `<redacted:present-but-not-disclosed>`。全量扫描 `out/` 确认密钥明文零泄漏。

**实际送入的命令约束**
- Link 记录的是"被请求的 argv"，不是内核 `execve` 实际解析后的二进制。
  `subprocess` 不经过 shell（除非显式 `bash -c`），argv 逐元素传递；
  但 PATH 解析、alias、符号链接替换都发生在 Link 之外，无法由 Link 自证。
- 包装器场景 Link.command 是 `bash wrapper.sh ...`，**真正运行的 `build_step.py`
  不出现在 Link.command 里**——命令包装造成的语义损失。

**采样时间（仅存在于观察器，Link 无此字段）**
- 顺序为：`recorder_cwd_at_start` → `materials_recorded` → 进程生命周期
  （记录 `wall_before → wall_after` 与 monotonic 差值）→ `products_recorded`
  → `environment_workdir_sampled`。
- 实测 `environment_workdir_sampled` 时间戳晚于进程结束时刻，证实 workdir 是
  **事后**在父进程采样，而非子进程启动瞬间的现场。

## 4. 观察边界（无法看到子进程内部时如何标记）

- 直接构建中子进程仅存活约 23ms，外部 `lsof` 轮询尚未命中进程已退出，记录为
  `<not-observable-externally:process-exited-before-poll>`，`corroborated=false`。
  此时只能采信子进程自报的 `APP_CWD`，外部独立佐证缺失——如实标记，不臆测。
- 进程内部内存、打开的文件描述符、内部状态机、未打印的环境变量值，外部均不可读。
- 子进程可在启动后自行 `chdir`（`build_step.py --internal-chdir` 演示）：
  记录器父侧 `getcwd()` 永远捕获不到该变化，Link.workdir 与进程真实位置进一步脱钩。
- stdout/stderr 只是"子进程选择吐出的内容"，不构成对其内部状态的证明。

## 5. 真实程序 → 证明字段映射（含不能证明的部分）

| 真实程序事实 | Link/证明字段 | 可证明强度 | 不能证明的部分 |
|---|---|---|---|
| 提交执行的 argv | `command` | 中：与 spawn argv 逐元素一致 | 不证明内核实际执行的二进制/别名/PATH 解析 |
| 包装后的真实程序 | （无字段） | 无 | `build_step.py` 被 `bash wrapper.sh` 隐藏，Link 看不到 |
| 记录器父进程 cwd | `environment.workdir` | 对父进程强 | 不证明子进程 cwd；包装器 chdir / 子进程内部 chdir 均漏报 |
| 子进程真实 cwd | 无直接字段；只能由 `products` 路径旁证 | 弱/间接 | Link 无字段承载，依赖外部 `lsof` 或子进程自报 |
| 环境变量键/值 | 实现不写；策略仅放行 workdir | 键名可由 spawn 环境知 | 子进程内变量**值**仅能靠其自报，Link 完全不承载 |
| 退出码 | `byproducts.return-value` | 强（wait 状态） | 不解释非零退出的内部原因 |
| 标准输出/错误 | `byproducts.stdout/stderr` | 中（仅当 `-s` 录制） | 仅子进程自愿输出，非内部状态；默认不录制 |
| 输入/输出文件内容 | `materials/products` 的 SHA256 | 强（哈希绑定） | 不证明文件由谁、以何逻辑产生 |
| 启动/结束时刻 | **无字段** | 无 | Link 模式无时间戳；时刻只能在带外观察器获取 |
| 主机名/平台 | 无字段 | 无 | `APP_HOSTNAME` 等仅在带外，Link 不记录 |
| 签名主体 | 外层 `signatures`（ed25519 keyid，见各 `*.link` 与 `out/ed25519.pub`） | 强（证明谁签了 Link） | 不证明 Link 内容与真实执行一致，只证明记录者签了这些字节 |

## 6. 复现

```sh
.venv/bin/python attestation-lab/runner/run_protected_builds.py   # 生成两类记录
.venv/bin/python attestation-lab/runner/crosscheck.py             # 对证 + 脱敏审计
grep -r "super-secret-value" attestation-lab/out/                 # 期望无输出
```

产物：`out/*.link`（真实签名 Link）、`out/*.surrogate.link.json`（替身 Link）、
`out/*.observer.json`（外部观察 + 采样时间线）、`out/crosscheck-report.json`（判定）。
