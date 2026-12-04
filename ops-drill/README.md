# ops-drill：后台写部分失败本地演练与值班恢复

针对发布后“一组数据库更新在后台执行、观察请求可能先结束、后台事务可能真正中断”的运维场景，
用**临时 SQLite 库 + 真实子进程 + SIGKILL** 复现两种情形，并由**同一个读回驱动的值班恢复流程**处置。

**运维手册（先读）**：[`运维手册.md`](./运维手册.md) —— 含判定矩阵、值班 6 步 SOP、本次实测读回记录、
`sqlite3` 手工取证命令，以及“哪一项已完成、哪一项凭同一批准恢复”的明确结论。

## 一分钟运行

```sh
./ops-drill/run_drill.sh
```

- 两个场景各自使用 `$TMPDIR/fb58424-drill-<run-id>/<scenario>/drill.db` 临时库：
  - `observe-first`：文件闸门控制观察请求先结束，后台 worker 随后成功提交 4 步 → 读回判定 `ALREADY_COMPLETE`，不用再提交。
  - `interrupt`：worker 在第 3 步未提交事务内被 `SIGKILL`（退出码 -9），SQLite 回滚该步 → 同一流程判定 `RESUME_SAME_APPROVAL`，凭同一批准 `APR-20261205-0000` 续跑第 3、4 步。
- 结束时打印 `18/18 断言通过`，退出码 0；证据写入 `ops-drill/evidence/run-<run-id>/`
  （`DRILL_REPORT.md`、`evidence.json`、逐场景读回/恢复 JSON、worker 事件流、数据库副本）。

## 自检

```sh
.venv/bin/python -m pytest ops-drill/tests -q -o addopts=
```

## 组成

- `background_write_drill.py`：演练程序与值班工具（`setup / observe / worker / readback / recover / run-all`），仅用 Python 标准库。
- `run_drill.sh`：一键入口（优先使用仓库 `.venv/bin/python`）。
- `tests/test_background_write_drill.py`：端到端 pytest 自检。
- `运维手册.md`：运维手册与实测证据（值班 SOP、判定矩阵、读回命令）。
