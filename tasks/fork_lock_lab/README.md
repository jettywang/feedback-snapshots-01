# filelock 子进程继承试验台（时间可控进程实验）

面向“预加载服务在派生工作进程前已创建一把 filelock”的值班排查。用**真实父子进程 + 本地合法临时文件**回答三件事：

1. 子进程继承锁时，哪些对象/句柄必须重建；
2. 父进程在哪个精确时刻真正释放锁；
3. 怎样凭实际轨迹区分「句柄已关」「锁可竞争」「本机行为不支持」。

实验脚本：`tasks/fork_lock_lab/lock_lab.py`（仅依赖标准库 + 本仓库可编辑安装的 `filelock`）。
一键运行：`bash tasks/fork_lock_lab/run_lab.sh`（约 30–60 秒，6 个场景全部带自动判定，退出码 0 即全部证据成立）。

最近一次基准运行（随交付物保存的轨迹）：

- 运行根目录：`tasks/fork_lock_lab/artifacts/20261205-014800-92670/`
- 控制台全量日志：`tasks/fork_lock_lab/artifacts/lab-run-20261205-014800.log`
- 环境：macOS 26.5.2 / Darwin 25.5 arm64（APFS 数据卷），Python 3.12.11，filelock `0.1.dev972+g3f769018d`（本检出 `3f76901`，4.3.2 之后基线）。

---

## 一、结论（先给值班答案）

**A. 必须重建的是“锁对象 + 描述符 + 库内注册表”，不是只重新 `acquire()`。**

- `FileLock` 持有的原生锁是 `fcntl.flock`，锁在 Unix 上绑定到 **open file description**，fd 经 `fork` 复制后父子指向同一描述符、同一把锁；`exec` 后带 `FD_CLOEXEC` 的 fd 会被内核关闭（本机实测 Python 3.12 `os.open` 默认 `FD_CLOEXEC=1`，filelock 的锁 fd 同样如此）。
- 本仓库 filelock 自带 fork 隔离：导入时经 `os.register_at_fork` 注册 `after_in_child=ensure_current_process`（`src/filelock/_core/_fork.py:201`）。子进程钩子会：
  - 关闭所有已登记的继承锁 fd（`src/filelock/_core/_fork.py:335`）；
  - 对每个锁实例调用 `_reset_after_fork_in_child()`：`lock_file_fd=None`、`lock_counter=0`、清空线程持有表/在途帧/声明路径，并把 `_creator_pid` 置为 `-1`（`src/filelock/_core/_state.py:350`）；
  - 重建 `Condition/RLock` 等同步原语、清空 `REGISTRY.held` 与构造签名缓存（`src/filelock/_core/_fork.py:303`、`src/filelock/_core/_fork.py:340`）；
  - 重置各类单例弱引用注册表（`src/filelock/_core/_lock.py:389`）。
- 因此 fork 子进程里**复用父进程那个 `FileLock` 实例是被显式禁止的**：再次 `acquire()` 会命中守卫并抛出
  `RuntimeError: UnixFileLock on <path> was inherited across fork; construct a new instance`
  （`src/filelock/_core/_acquire.py:179`，消息在 `src/filelock/_core/_acquire.py:182`）。
  子进程必须 `FileLock(同一锁路径)` 新建实例、新 open、新 flock。
- `subprocess`（fork+exec）路径在本机 CPython 3.12/macOS 上**不触发** `os.register_at_fork` 回调（能力场景实测 `subprocess_atfork_hooks_fired=false`）；但 `FD_CLOEXEC` + `subprocess` 默认 `close_fds=True` 已保证 exec 后的工作进程是全新解释器、零继承状态，同样必须自建锁。

**B. 父进程“真正释放”的时刻是 `flock(fd, LOCK_UN)` 成功返回，不是 `close(fd)`，更不是对象析构。**

- 释放路径 `UnixFileLock._release()` 先 `unlock_fd(fd)`（即 `fcntl.flock(fd, LOCK_UN)`，`src/filelock/_native/_unix.py:453` 与 `src/filelock/_native/_unix.py:79`），再清状态、再 `os.close(fd)`（`src/filelock/_native/_unix.py:455`）。试验用内核埋点把这两个边界分别落 `kernel.flock LOCK_UN ok` 与 `kernel.close`。
- 基准运行中，父 `LOCK_UN` 到独立合法进程首次获锁的延迟：fork-filelock 9.3 ms、spawn-exec 5.6 ms、raw-fork-unlock 26.1 ms、soft-marker 44.6 ms、raw-fork-exit 子进程释放后 9.2 ms（轮询间隔 20–50 ms 量级）。竞争有多个合法 contender 时，首个赢家可能是刚重建的 worker，时间线里能看到完整串行化。
- **进程退出是兜底释放，但有例外**：若子进程保留了指向同一 open file description 的 dup fd（典型：绕过 filelock 登记的裸 `flock` fd，或把 fd 传给 fork  worker 自行持有），父 `os._exit` 只关掉父侧引用，锁随子进程的描述符继续存活。`raw-fork-exit` 场景实测：父退出后 1.5 s 内第三方 69 次 NB 轮询全部 `EWOULDBLOCK`，lsof 在父死后仍显示子进程 `4u REG ... <同一 inode> raw-lockfile`，直到子进程自己 `LOCK_UN`。filelock 托管的 fd 会被 fork 钩子在子进程关闭，所以走 filelock 接入没有这个坑。
- SoftFileLock（flock 不可用文件系统的降级原语）的“释放”是删除标记文件（`Path.unlink`，`src/filelock/_soft/_exclusive/_publication.py:169`），竞争者靠 `O_CREAT|O_EXCL` 重建标记；轨迹签名是 `kernel.unlink` 而非 `flock`。

**C. 本机能力已实测，不支持分支也有可复现演练。**

基准 `capability` 场景实测：`fcntl` 可用、运行目录 flock 探测 `supported`、`os.fork`/`register_at_fork` 存在、`os.open` 默认 `FD_CLOEXEC=True`、文件系统为 APFS。若目标机/挂载点返回 `ENOSYS`（或无 fcntl/fork），那是**平台/文件系统能力问题**，不能按“锁被同行持有”解读；filelock 会自动降级 SoftFileLock（`soft-marker` 场景演示同一路径的标记锁竞争与 unlink 释放）。部署前可对目标目录跑 `python tasks/verify_filesystem.py <dir>` 做互斥实测。

---

## 二、怎么跑（时间可控）

```sh
# 全套（默认 hold=2s，证据写入 tasks/fork_lock_lab/artifacts/<时间戳-pid>/）
bash tasks/fork_lock_lab/run_lab.sh

# 或直接用仓库虚拟环境
.venv/bin/python tasks/fork_lock_lab/lock_lab.py run --scenario all

# 单场景 + 时间旋钮：父持锁 5 秒、观察者 20ms 轮询、收尾 1 秒
.venv/bin/python tasks/fork_lock_lab/lock_lab.py run \
  --scenario fork-filelock --hold 5 --interval 0.02 --tail 1

# 人工控制释放时刻（值班边看轨迹边触发）：
.venv/bin/python tasks/fork_lock_lab/lock_lab.py run \
  --scenario fork-filelock --release-trigger file --manual-timeout 120
# 另一个终端，选定 <run_dir> 后：
.venv/bin/python tasks/fork_lock_lab/lock_lab.py release <run_dir>

# 回看任意一次运行的人类时间线 + 判定
.venv/bin/python tasks/fork_lock_lab/lock_lab.py show <run_dir>
```

常用旋钮：`--hold`（父受控持锁秒数，释放边界）、`--interval`（轮询粒度）、`--child-hold`（重建子进程持锁时长）、
`--child-release-delay`（raw-exit 子进程在父退出后多久释放）、`--tail`、`--wait-timeout`、`--release-trigger {timer,file}`、
`--out-root`（默认 `$FORK_LAB_OUT_ROOT`，否则 `$TMPDIR/fork-lock-lab`；`run_lab.sh` 固定写到仓库 `artifacts/`）。
短时序冒烟可用 `--hold 0.6 --tail 0.3 --child-release-delay 0.6`（已验证 6 场景仍全绿；时序越紧，进程启动/调度对毫秒指标影响越大，正式读数建议默认 2 s）。

---

## 三、场景与证据对应

| 场景 | 拓扑（全部真实进程） | 证明的问题 | 基准判定 |
|---|---|---|---|
| `capability` | 本进程探测 + 一次 `os.fork` 对照 + 一次 `subprocess` noop | 本机 flock/fork/CLOEXEC/at-fork 真实能力；subprocess 是否触发 at-fork 回调 | 6/6 PASS |
| `fork-filelock` | 编排父持 `FileLock` → `os.fork` 子进程复用同一实例并探测 → 新建实例；2 个独立 observer（裸 flock 轮询 + filelock 阻塞） | 钩子前原始 fd 存活；钩子关闭 fd（EBADF）；对象重置；复用抛 RuntimeError；新实例竞争失败；父 `LOCK_UN` 后毫秒级有人获锁；子进程重建成功 | 9/9 PASS |
| `spawn-exec` | 父持 `FileLock` → `subprocess` 启动全新解释器 `exec-worker`；同样 2 个 observer | exec 后父 fd 号码 EBADF（CLOEXEC+close_fds）；新进程零状态、自建锁；释放后获锁 | 5/5 PASS |
| `raw-fork-exit` | 独立 `raw-parent` 角色裸 `flock` 持锁 → fork `raw-child` 保留 dup fd → 父 `os._exit` 不解锁；observer 持续轮询；子进程 1.5 s 后自行 `LOCK_UN` | 锁绑定 open file description；父退出≠锁释放；继承描述符的子进程才是续持者；lsof 跨父死后佐证 | 7/7 PASS |
| `raw-fork-unlock` | 同上，但父在受控时刻显式 `LOCK_UN`+`close`，子进程保留 dup | 显式解锁作用于共享描述符，一次 UN 即全局释放；父 close 后子 dup 仍可访问 | 6/6 PASS |
| `soft-marker` | 父用 `SoftFileLock` 持标记；soft observer 轮询；父释放（unlink） | flock 不可用时的降级原语：存在性标记 + O_EXCL + unlink 释放与竞争时序 | 5/5 PASS |

每个场景目录产物：

- `events/<role>-<pid>.jsonl`：各进程调用轨迹，每条含 `seq/mono(CLOCK_MONOTONIC, 同机跨进程可排序)/wall/pid/ppid/role/event` 与细节；
- `events/kernel.jsonl`：`kernel.flock`（含 `op_names/ok/errno/duration`）、`kernel.close`、`kernel.unlink` 内核边界；
- `events/atfork-bootstrap-<childpid>.jsonl`：**早于 filelock 钩子注册**的引导回调，记录 filelock 重置前的原始 fd `F_GETFD/fstat`；
- `events/child-old-fd-probe-<pid>.jsonl`：子进程入口、打开任何新文件之前的 fd 探测（避免 fd 号码复用误判）；
- `events/lsof-*.txt` 与事件内 `lsof_lock_lines`：`lsof -p` 句柄快照（如 `4u REG ... <inode> .../lockfile`）；
- `markers/*.json`：`raw-parent-ready`、`parent-released`、`parent-exiting`、`release-now`、`raw-child-finished` 等时间协调标记（含 mono/pid）；
- `merged.jsonl`：全进程事件按 monotonic 合并排序；`timeline.txt`：带 `T+秒` 与 pid/ppid 的人类可读轨迹；
- `verdict.json`：逐项检查（`checks`）、关键时延指标（`metrics`）、以及 `oncall_classification` 三分类证据；`../run-summary.json` 汇总六场景。

快速看关键轨迹：

```sh
RR=tasks/fork_lock_lab/artifacts/20261205-014800-92670
grep -E "atfork.bootstrap_child|child.old_fd_probe|inherited_object_after_hooks|reuse_inherited_raised|LOCK_UN|observer.acquired" \
  "$RR/fork-filelock/timeline.txt"
grep -E "os_exit_imminent|still_holding_after_parent_exit|releasing_inherited|observer.acquired" \
  "$RR/raw-fork-exit/timeline.txt"
```

---

## 四、值班判读决策表（据实际轨迹，不看平台名猜）

| 轨迹签名（以 `verdict.json`/`timeline.txt` 为准） | 判定 | 值班动作 |
|---|---|---|
| 子进程 `atfork.bootstrap_child` 显示钩子前 `raw_fd_alive=true`、同 inode；随后 `kernel.close`（子 pid，锁 fd 号）；子进程最早探测 `child.old_fd_probe closed=true errno=9(EBADF)`；`child.inherited_object_after_hooks` 为 `creator_pid=-1,is_locked=false,counter=0,ctx_fd=null`；复用旧实例得到 `RuntimeError: inherited across fork`；**同时**独立 observer 仍报 `errno=35 EWOULDBLOCK` | **句柄已关/对象已重置，但父锁仍在持有**（预期的 filelock fork 隔离） | 不是锁泄漏也不是已释放。让 worker 新建 `FileLock(同路径)` 自行 acquire；检查业务是否错误缓存/复用了父锁实例或 fd |
| `kernel.flock ... op_names=["LOCK_UN"] ok=true`（持锁父 pid）之后，`observer.acquired` 或重建 worker 的 `rebuilt_acquired` 在百毫秒内出现；`metrics.release_to_first_contender_ms` 很小；阻塞 observer 的 `wait_seconds` 与持锁时长吻合 | **锁可竞争/父已真正释放** | 以该 `LOCK_UN` 时间戳为释放点对齐业务日志；若有人报告“锁没释放”，对比其观察进程是否用了不同路径/inode（见下“陷阱”） |
| 父进程 `os._exit`/崩溃后，`raw_child.still_holding_after_parent_exit closed=false` 且 lsof 仍有 `REG ... <锁 inode>`；第三方在父退出后持续 `contended errno=35`，直到子进程出现 `LOCK_UN`/close | **锁被继承同一 open description 的子进程续持**（裸 fd/自研锁路径，未走 filelock fork 隔离） | 定位保留 fd 的 worker；在子进程显式 `flock(LOCK_UN)`+`close` 或让其退出；接入侧改用 filelock 托管或确保 fork 后关闭继承 fd |
| `capability.json` 中 `flock_on_run_dir` 为 `unsupported:...errno=ENOSYS`、`fcntl_module=false`、`os_fork=false`；轨迹出现 `kernel.flock error errno=...`（非 35）或只有 `SoftFileLock` 的 marker/unlink 事件 | **本机/本文件系统行为不支持该锁机制** | 不要按“竞争”处理。确认挂载类型（NFS/SMB/特殊 FUSE）；filelock 会降级 SoftFileLock，需所有协作方都用 Soft 语义；跑 `tasks/verify_filesystem.py`；Windows 上是 `LockFileEx` 另一套句柄语义 |
| 探测某个旧 fd 号时 `F_GETFD` 成功但 `fstat_ino` 与锁文件 inode 不一致（本试验曾在子进程先开轨迹文件后复现 fd 号码 4 被复用） | **fd 号码已被复用，探测对象不是原锁句柄** | 以“最早探测（打开新文件前）+ `kernel.close` + 锁路径 inode/lsof”三重证据判断；不要只凭 fd 号或单次 `fstat` 下结论 |

三分类在每个 `verdict.json` 的 `oncall_classification` 里都有 `pass/evidence_events/conclusion`，可直接被值班脚本消费；`lock_lab.py run` 的退出码为 0 当且仅当全部检查通过。

---

## 五、对“预加载服务 + filelock”接入的落地建议

1. 父进程在派生 worker 前创建并持有 `FileLock` 是安全用法：4.3.x 的 fork 钩子会在 fork 子进程关闭托管 fd 并重置对象，避免父子共享同一把 flock 的生命周期歧义。
2. **Fork 型 worker**：不要把父的 `FileLock` 实例传入/在子进程复用；worker 内 `FileLock(lock_path)` 新建，按业务选择 `acquire(timeout=...)`/`blocking=False` 与轮询间隔。需要“父预热期间 worker 等待”时，让 worker 自己阻塞获取即可（父释放后自然唤醒/轮询成功）。
3. **Spawn/exec 型 worker**（`subprocess`、`Popen`、进程池）：依赖默认 `close_fds=True` 与 CLOEXEC 的干净隔离；仍应在 worker 内新建锁与自己的调用轨迹。不要假设 `os.register_at_fork` 回调会在 subprocess 的 fork-exec 中运行（本机实测不触发）。
4. 若接入里存在**绕过 filelock 的裸 `fcntl.flock` fd 或显式传 fd 给 fork worker**：必须把 open file description 生命周期算清楚——一次 `LOCK_UN` 作用于共享描述符；父退出不释放被孩子引用的锁；在每个 fork 子进程里关闭/解锁继承副本，或改用 filelock 的登记机制（`register_owned_descriptor` 等内部钩子会处理）。
5. 排障取证以三方 observer + `kernel.jsonl` + lsof/inode 为准；`lock.is_locked` 只反映本进程对象状态，`lock.lock_counter` 是本实例重入计数，都不能证明内核锁是否仍被别人持有。
6. 部署前在真实锁目录跑一次本试验 `--scenario capability` 与 `tasks/verify_filesystem.py`；对不支持 flock 的文件系统，确认降级 SoftFileLock 的 marker 语义（PID/host 记录、sticky 目录、unlink 权限）满足值班预期。

---

## 六、安全与边界

- 所有锁文件、标记、轨迹只写 `--out-root`（默认 `$TMPDIR/fork-lock-lab`）或 `run_lab.sh` 指定的仓库 `tasks/fork_lock_lab/artifacts/`；不访问网络、不打开外部服务、不触碰系统目录。
- 涉及的进程都是本机实验角色（fork 子进程或 `sys.executable` 重入的脚本角色）；角色均有等待超时并自行退出，`raw-fork-exit` 的父角色按设计 `os._exit`，其子进程最迟在 `--child-release-delay` 后释放并退出；编排器负责回收 observer。
- `lsof`/`df` 仅做只读快照；不修改仓库 `src/` 与既有测试。
- 用其他解释器运行时需先安装 filelock（如 `uv pip install -e .` 或使用仓库 `.venv/bin/python`）。
