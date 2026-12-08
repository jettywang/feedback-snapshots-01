# 代次感知的 WAL 交接恢复（SS-261208-W18）

一个基于 **APSW + SQLite (WAL)** 的维护服务恢复组件与端到端演练。它解决的问题是：

> 同一路径 `app.db` 承载两代数据库（旧代用于回滚、新代用于交接）。一次演练只把
> 新代主文件 `rename` 到规范路径，交接进程就在侧文件（`app.db-wal` /
> `app.db-shm`）移交之前异常退出。重开后 SQLite 把**新主文件**与**旧代 WAL**
> 按同名路径自动配对；WAL 帧只按页号寻址、格式里没有“主文件代次”令牌，于是
> 同一页号可能从错误代的 WAL 读出，形成混合视图：能返回行、`integrity_check`
> 仍为 `ok`，但新数据摘要对不上。

## 为什么 stock SQLite 会拼出混合视图

- SQLite 的 WAL 头只含 magic、页大小、checkpoint 序列和**随机 salt**；salt 同时
  写在 `-shm` wal-index 中，但主文件头里没有任何指向某个 WAL 的代次标识。
- 侧文件名由主文件名加 `-wal`/`-shm` 后缀派生，路径相同就会被关联到一起，
  与主文件 inode/内容属于哪一代无关。
- WAL 帧按 `(页号, salt, 校验和)` 覆盖主文件页；两代库页大小、schema、页号布局
  相同（本演练刻意保持 4096B/同构），错配不会报错，只产生逻辑上不一致的视图。

## 方案构成

| 模块 | 职责 |
| --- | --- |
| `generation_recovery/identity.py` | 解析主文件头（页大小@16、变更计数、页数）与 WAL 头（页大小、salt、帧数）；`fstat` 真实文件对象身份 `(st_dev, st_ino)`；SHA-256；扫描本进程打开的常规文件 fd（`/dev/fd`）；逻辑摘要 `logical_digest`；`GenerationManifest` 代次清单。 |
| `generation_recovery/router.py` | `GenerationRoutingVFS(apsw.VFS)` + `RoutedVFSFile(apsw.VFSFile)`：连接使用合成逻辑名 `<root>/.routed/<gid>/app.db`，VFS 把主文件与 `-wal/-shm/-journal` 全部解析到 `generations/<gid>/` 同一代次目录，委托默认 Unix VFS 打开（原生保留 WAL/xShm）；`VFSHandleRegistry` 记录每次 `xOpen` 的请求名、解析路径、标志与真实 inode。 |
| `generation_recovery/service.py` | `GenerationMaintenanceService`：构建单事务代次（关闭自动 checkpoint，数据提交留在本代 WAL）、硬链接部署旧代到 `live/`、交接暂存、`recover()` 代次识别 → 隔离异物侧文件到 `quarantine/<run>/`（只改名不删除）→ 重装目标代自己的 WAL → 重开并校验逻辑摘要；`open_version(gid)` 经路由 VFS 提供旧/新版本端点；`audit_handles()` 对照进程 fd 与 VFS 记录。 |
| `generation_recovery/drill.py` | 端到端演练与 CLI；`handoff`/`naive` 两个子进程阶段：交接子进程只换主文件、写“未完成交接台账”后 `os._exit(42)`；只读新进程重放事故。 |
| `drill_generation_wal.py` | 仓库根的可执行入口。 |
| `tests/test_generation_recovery.py` | pytest 验收：头解析、2 MiB 全流程、32 MiB 恢复 < 2s、页大小不一致检测与修复。 |

## 目录布局（演练运行后）

```
<root>/
  live/app.db[,-wal,-shm]        # 规范路径；事故后 = 新主文件 + 旧代侧文件
  generations/gen-old/            # 旧代完整集合 + generation.json（回滚取证）
  generations/gen-new/            # 新代完整集合（含那一笔提交的 WAL）+ 清单
  staging/app.db                  # 交接用新主文件副本（子进程 rename 到 live）
  handoff/handoff.json            # 交接台账：status=incomplete_after_main_swap
  quarantine/drill-recovery/      # 被隔离的旧代 -wal/-shm（证据保留）
  drill-report.json               # 全部检查、计时、句柄审计与摘要
```

## 运行

```sh
# 32 MiB 标准演练（默认预算 2 秒），全部检查通过时退出码 0
.venv/bin/python drill_generation_wal.py

# 快速变体 / 自定义目录与预算
.venv/bin/python drill_generation_wal.py --size-mib 2 --root "$TMPDIR/genwal-fast"
.venv/bin/python drill_generation_wal.py --size-mib 32 --max-recovery-seconds 2.0

# pytest 验收（含 32 MiB < 2s 断言；可用 GENWAL_SKIP_32MIB=1 跳过）
.venv/bin/python -m pytest tests/ -v
```

最近一次本机（macOS arm64, APSW 3.54.1 / SQLite 3.54.1, 4096B 页）32 MiB 演练：
每代 WAL 32.27 MiB（8214 帧），`recover()` 端到端（识别 + 隔离 + 拷贝 32MiB WAL +
WAL 恢复 + 全量逻辑摘要）约 **0.06 s**，整轮演练进程约 **0.8 s**，30 项检查全部
`PASS`。原始输出与报告见 `evidence/32mib-drill.log` 与
`evidence/32mib-drill-report.json`。

## 验收要求 → 实现/证据对照

- **区分两代及各自侧文件，同名路径不拼混合视图**：`recover()` 用主文件 SHA-256/
  头指纹识别主代，用 WAL salt / inode / WAL SHA 识别侧文件代；错配时把异物
  `-wal/-shm` 改名隔离到 `quarantine/`，再装入主代自己的 WAL。服务连接则由
  `GenerationRoutingVFS` 按 `gid` 把主文件与全部侧文件路由到同一代目录，
  从机制上杜绝跨代配对。
- **长时间旧读者**：驱动进程在换主文件前以 `BEGIN` + 查询建立快照的
  `old_reader` 贯穿崩溃与恢复；恢复路径不关闭、不触碰它；演练断言崩溃后与恢复后
  其摘要始终等于旧代。`/dev/fd` 审计显示其主/WAL inode 一直被 fd 持有。
- **新一代一笔提交 + 未完成交接退出**：新代 8192 行批量写入在单个事务中提交
  （数据帧全部留在 `gen-new/app.db-wal`）；交接子进程完成主文件 `os.replace`
  与台账记录后以 `os._exit(42)` 异常退出，侧文件移交步骤均为 `false`。
- **页大小 / 文件对象 / 逻辑值三路对照**：检查主头与 WAL 头 `page_size`；
  对照 manifest 记录的 `(dev,ino)`、`live` 路径 `stat`、进程 `/dev/fd` 真实 fd 与
  VFS `xOpen` 记录；对照 SHA-256 逻辑摘要（含 `kv` 有序行与 `meta`）。
- **恢复后一致的旧/新版本**：恢复后的规范 `live/app.db`（stock APSW）摘要等于
  NEW；路由 VFS 的 `gen-old`/`gen-new` 端点分别返回 OLD/NEW；旧读者持续 OLD。
- **历史读者生命周期不被强制中断**：恢复只做文件改名/拷贝与新连接打开，不向
  旧读者发送关闭；测试在全部断言结束后才在清理阶段关闭它。
- **32 MiB 恢复 < 2 秒**：恢复是元数据优先 + 单次侧文件安装，不做全库 Python
  重写；`drill-report.json` 记录 `recovery.elapsed_seconds`，CLI 与 pytest 均
  以 2.0s 为硬阈值。

## 作为库使用的最小示例

```python
from generation_recovery.service import GenerationMaintenanceService
from generation_recovery.identity import logical_digest

svc = GenerationMaintenanceService("/srv/data")          # 注册代次路由 VFS
old = svc.build_generation("gen-old", "OLD", 1, row_count=8192)
new = svc.build_generation("gen-new", "NEW", 2, row_count=8192)
svc.deploy_to_live("gen-old")                            # 旧代上线（硬链接集合）
# ... 外部交接只换 live/app.db 后进程崩溃 ...
report = svc.recover()                                   # 识别/隔离/重装/校验
assert report.digest_matches and report.recovered_tag == "NEW"
old_conn = svc.open_version("gen-old")                   # 一致的旧版本端点
new_conn = svc.open_version("gen-new")                   # 一致的新版本端点
svc.close()
```
