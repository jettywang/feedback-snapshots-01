# T022 Faktory 双 broker 换手 / worker 标识与退役验证

本题（`feedback-...-400-T022`）的端到端演练脚手架。所有脚本只依赖 Python 标准库
与仓库内 Ruby 代码，通过 `.lab/lab.py` 提交到隔离 Linux 实验室运行；每次请求都会
拉起一对独立的 `contribsys/faktory:1.10.0`（`LAB_OLD_HOST:7419` 旧端、
`LAB_NEW_HOST:7419` 新端，Web 在 7420），并把本工作区挂载为 `/work`
（Ruby profile 已设置 `RUBYLIB=/work/lib`、`GEM_HOME=/opt/feedback-gems`）。

## 主验收演练（推荐）

```bash
python3 .lab/lab.py --seconds 220 -- python3 scenario/t022_lab.py
```

`scenario/t022_lab.py` 在一个 peer 容器内：

1. 用真实 `faktory-worker` 进程拉起 4 个角色（`qa`、`qb`、`qa+qb` 严格有序、
   `qa,2+qb` 加权），每个角色独立 WID、标签和队列范围，先全部连旧端；
2. 以固定 30 job/s 的主负载测量切前每秒确认量（Faktory `/stats` 的
   `total_processed` 差分）；
3. 启动双写流：300 个逻辑业务键各自带相同 `biz` 同时推到新旧两端，作业内用
   共享文件栅栏保证同一业务只生效一次；
4. 在新端以相同队列配置拉起同一组角色（“重载/换手”），主负载切到新端，测量
   切后确认速率（断言 ≥ 切前 90%），并逐队列核对接收范围与 identity 文件；
5. 向旧端 `qa` 注入 8 个 1.4s 慢件，在其被 `mix/wgt` 角色领取后发 SIGTERM，
   验证已开始业务排空且各完成一次；
6. 优雅停止全部 8 个 worker，轮询 `/busy` 测量 WID 从 broker 退役的时延
   （断言 ≤ 2s；修复后实测 ~0.001s）；
7. 回放 `/busy` 快照，确认进程存活期间没有健康 WID 无故消失。

结果写入 `scenario/state/<run-id>/report.json`， stdout 打印
`T022_PASS/T022_FAIL` 与 `T022_SUMMARY`，全部通过时退出码 0。最近一次在修复后
代码上的运行：**19/19 PASS，吞吐比 1.13（30.0 → 34.0 ack/s），8/8 退役 0.001s，
300 个双写键恰好 300 次生效 + 300 次栅栏跳过**（见 `evidence/t022-fixed-report.json`）。

`T022_MODE=broken` 时演练改用 `scenario/pristine`（base `91ce1bc` 的 git
worktree；对照后已清理，可用 `git worktree add --detach scenario/pristine
91ce1bc` 重建）的代码与可执行文件运行同一演练。实测 stock Faktory 1.10 在整个
worker 进程退出、所有连接关闭后也会很快从 `/busy` 移除 WID（固定/基线均约
0.001s，见 `evidence/reap-*-contrast.json`），因此题面的“错误退役/仍可分配”
关键在跨重载的 WID 复用、heartbeat 生成线程泄漏、端点连接池钉死、无显式注销与
心跳周期过长——这些由 `test/identity_test.rb` 与
`test/launcher_lifecycle_test.rb` 用确定性假件覆盖（基线没有
`Client.wid`/`worker!(wid)`、`Launcher` 不停止 heartbeat 线程、也没有
`Faktory.use_server`/`close_server_pool`），并由本演练的真实进程舰队验证
整体验收（19/19）。

## 其它脚本

- `t022_worker.rb`：被 worker 用 `-r` 加载的作业应用，写共享 JSONL 台账与
  原子栅栏，记录每个作业的 start/finish/skip 与进程 WID/队列。
- `t022_smoke.py`：单 worker 快速冒烟（启动→注册→3 作业→SIGTERM→退役时延）。
- `t022_reap_contrast.py fixed|broken`：固定/基线代码的退役时延对照。
- `t022_diag.rb`：用 gem 直连排查推送/队列/worker 的诊断脚本。
- `stub/simplecov.rb`：实验室镜像未装 simplecov 时的空桩，使 `test/helper.rb`
  可在 `RUBYLIB=scenario/stub:/work/lib` 下运行。
- `stub/tcp_relay.py` + `run_unit_suite.sh`：把容器内 `127.0.0.1:7419` 转发到
  `LAB_OLD_HOST:7419`，以便 `test/helper.rb` 硬编码的 `localhost:7419`
  跑完整顶层 minitest 套件。

## 新增单元测试

```bash
# 主机（使用仓库自带 .venv/gems 的 connection_pool 与系统 minitest）
GEM_HOME="$PWD/.venv/gems" RUBYLIB="$PWD/scenario/stub" \
  /opt/homebrew/opt/ruby@3.3/bin/ruby -Ilib -Itest \
  test/identity_test.rb test/launcher_lifecycle_test.rb
```

实验室 Linux Ruby 3.3 + minitest 6 下同样通过（12 个新用例）。
