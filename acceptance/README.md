# R096 验收探针：进程内双 DRb 服务的体积规则隔离

对应题面「同一 Ruby 进程有两个 DRb 服务……把体积规则只作用在目标入口」。
本目录是不依赖 test-unit 的独立验收装置，全部通过 `.lab/lab.py` 在隔离 Linux
容器（`/work` 挂载本仓库）中运行：

```bash
# 修复后的库（默认 RUBYLIB=/work/lib，即 ../lib）
python3 .lab/lab.py --seconds 150 -- ruby acceptance/drb_load_limit_acceptance.rb

# 对照：用修复前的种子库（acceptance/seedlib 为 git HEAD 930f1d4 的 pristine drb）
python3 .lab/lab.py --seconds 150 -- bash -c \
  'DRB_LIB_DIR=/work/acceptance/seedlib ruby acceptance/drb_load_limit_acceptance.rb'
```

## 拓扑

- `drb_scenario_server.rb`：**独立长驻 Ruby 进程（PID 全程不变）**，在同一进程内
  起两个 `DRb::DRbServer`，分别绑定两个独立回环端口：
  - `report`：目标「大报表」入口，初始 `:load_limit = 16 MiB`，可在运行中按实例调整；
  - `ops`：另一个独立端口的运维小调用入口，`:load_limit = 4 MiB`，永不被目标改动。
  - 控制命令走 STDIN 的 JSON-lines（`global` / `adjust` / `gc` / `rss` / `shutdown`），
    事件走 STDOUT JSON-lines；服务不重启、URI/PID 不变。
- `drb_load_limit_acceptance.rb`：纯客户端驱动进程（自身不启动 DRb 服务，因此
  所有 `DRbObject` 调用都走真实 TCP，不会触发同进程 `DRb.here?` 本地直通）。
  它编排调整时序、16 路并发、逐调用身份记录、RSS 与 PID 断言，并写出：
  - `run-records.jsonl`：每次调用一条记录（peer、route、port、kind、ok、
    服务自报身份 `service/port/pid`、错误类与消息、耗时）；
  - `acceptance-result.json`：21 项检查的完整报告。

## 覆盖的验收点（修复后实测 21/21 通过）

- 调整前已接纳的 2 MiB 大报表调用（服务端方法先发出 `report-started` 并保持在途）
  在收紧规则后仍按校验和完整返回。
- 另有一条 1 MiB 的**慢速分段原始流**：4 字节长度头在旧限值下通过检查后，
  载荷分块发送、中途执行收紧，流仍完整读完且校验和一致
  （对应「老分段流」与「恰在调整前接纳」）。
- 先施加进程级 `DRbServer.default_load_limit(64)`（事故中错误的全局杠杆）：
  两个已运行实例的限值不变，`ops` 端口的真实小调用照常成功。
- 再通过目标实例的 live 配置/新访问器把 `report` 收紧到 2048 字节：
  规则只作用于 `report`，`ops` 仍为 4 MiB。
- 16 个客户端线程经启动屏障同时发起，每 peer 6 次共 96 条并发记录：
  - 32 条 `ops` 小调用全部成功，返回身份均为 `service=ops`、端口与服务器 PID 正确；
  - 32 条 `report` 小调用（96 字节载荷，单包低于 2048）全部成功，身份为 `report`；
  - 32 条 8192 字节超限调用全部得到明确失败：
    `DRb::DRbConnError: too large packet 8204`（错误经 DRb 应答回传，连接按失败关闭）。
- 每次成功调用都逐条记录服务身份；失败记录保留目标路由/端口与明确错误。
- 服务器 PID 在所有事件与子进程 PID 中保持一致， workload 后两个端口仍可调用。
- RSS：就绪 VmRSS ≈ 12.2 MiB，并发与 GC 后 ≈ 15.9 MiB，**新增 ≈ 3.6 MiB
  （≤ 20 MiB 预算）**；VmHWM ≈ 18.8 MiB。
- 控制面 `shutdown` 后服务器进程以 0 退出。

## 修复前对照（seedlib，930f1d4）

同一探针在 pristine 库上为 **19/21**，恰好缺两项：

- 不存在实例级 `DRbServer#load_limit=`（`accessor_available=false`）；
- 即便直接改 `server.config[:load_limit]`，TCP 监听层复制了一份配置哈希、
  `DRbMessage` 又在连接建立时缓存标量，收紧对已接受连接不生效：
  32 条超限调用全部错误地成功（`report_overlimit_failure=0`）。

这正是「体积规则与 server 单实例配置的作用域不匹配」导致的跨入口污染/失效。

## 仓库内回归测试

`test/drb/test_load_limit_scoping.rb`（test-unit，3 个用例 / 20 断言）覆盖：
双服务实例限值互不污染、运行时 `load_limit=` 与 `config[:load_limit]=` 两条
作用域路径、全局默认只影响之后新建的服务器、以及收紧时在途大报表完整结束。
该文件在修复后于 Linux 容器用 test-unit 3.7.5 + test-unit-ruby-core 运行
**3/3 通过**；在 seedlib 上 **3 个用例全部报错**（缺少 `load_limit=`）。

同一环境下跑上游全套（`RUBYLIB` 前置 `lib`）：

- `test/drb/test_drb.rb`：58 tests / 305 assertions，0 failure / 0 error；
- `test/drb/test_acl.rb`：12 / 95；
- `test/drb/test_drbunix.rb`：25 / 62；
- `test/drb/test_drbssl.rb`：26 / 63（日志见 `upstream-*.log`）。
