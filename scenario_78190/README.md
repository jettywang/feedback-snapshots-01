# 78190 在线切时区跨重复钟面 —— 端到端验收探针

本目录是本题（APScheduler `a37e6c9`）的黑盒验收脚本，只依赖 APScheduler 公共 API
与标准库，不修改被验证的库代码。

- `recon_tz.py`：`CompressedFallBack`，把夏令时回退造成的“同一本地钟面出现两次”
  压缩到几十秒内（偏移差 60s，两个 fold 相隔 60 个真实秒），走的是与
  `America/New_York` 相同的 `fold`/`utcoffset`/`fromutc` 路径。
- `recon_acceptance.py`：启动**一个**真实 `AsyncScheduler`（`MemoryDataStore` +
  `LocalEventBroker` + thread/async 执行器），包含：
  - `trigger`：压缩时区下 CronTrigger 连续枚举 fold=0/fold=1 两个真实 UTC 时点，
    且 pickle 往返后仍保留；
  - `race`：用门控 `add_job` 把“处理中”与“在线换时区 T1→T2→撤回 T1”精确交叠，
    检查调度器存活且已发布的计划时点唯一；
  - `dst`：头条场景。站点 A 的分钟级 cron 命中重复钟面的两次出现；在第一个
    fold（u1）作业入队时门控，执行在线切换到 `Europe/London` 并立即撤回压缩
    回退时区；邻站 B 使用 `Asia/Shanghai` 的 5 秒 cron 测量触发偏差。

运行：

```bash
# macOS 工作区 venv（仅需 APScheduler 运行依赖）
.venv/bin/python scenario_78190/recon_acceptance.py all

# 隔离 Linux 容器（Python 3.13，源码以 PYTHONPATH=/work/src 挂载）
python3 .lab/lab.py --seconds 230 -- python3 scenario_78190/recon_acceptance.py dst
```

`dst` 以单行 `RECEIPT {...}` 输出每项验收布尔值，全部满足时退出码 0。

## 实测结论（修复后）

- macOS CPython 3.12.11 与 Linux 容器 CPython 3.13.5 上 `dst` 均 `ok=true`。
- 同一本地钟面（如 `23:48:00`）的两次出现分别在真实 UTC `22:48:00 fold=0`
  与 `22:49:00 fold=1` 各执行一次，业务编号分别为
  `RECON-site-recon-a-20261211T224800` / `...T224900`，无重复编号、无突增桶。
- 邻站 B（5s 节拍）稳态触发延迟 p95/最大值约 5–14 ms（容器内 steady_max 13.8 ms），
  远低于 100 ms；启动后首个样本有数百 ms 的冷启动抖动，不计入稳态。
- 同一探针在未修复的 `a37e6c9`（`PYTHONPATH` 指向干净 worktree）上
  `repeated_face_pair_once=false`：fold=1 窗口因
  `fire_time + misfire_grace_time` 的 timedelta 加法把 `fold` 重置为 0、
  截止时点回退一个偏移差而被 `missed_start_deadline` 丢弃；
  `Job.original_scheduled_time` 的同类 fold 丢失还会把第二个窗口的业务编号
  塌缩回第一个钟面，造成收件人看到重复编号。

仓库内回归测试见 `tests/test_timezone_hotfix_78190.py`（4 个用例，
`pytest -m "not external_service"` 可在无外部服务时运行）。
