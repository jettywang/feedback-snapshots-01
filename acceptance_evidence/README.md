# Writer PRAGMA 验收证据（FB-20261205-WORK-58518）

针对 Peewee `SqliteQueueDatabase` 维护账本的后台 Writer 验收演练。验收项选用
Peewee / SQLite 现有的两项 PRAGMA：

- `foreign_keys`：批准值 `1`（ON）
- `busy_timeout`：批准值 `5000`（毫秒）

## 复现命令

```sh
# pytest 验收（3 个用例，含完整演练与读连接替身反例）
.venv/bin/python -m pytest -q -o addopts= tests/test_sqliteq_writer_pragma_acceptance.py

# 仓库自带 unittest 入口
.venv/bin/python runtests.py test_sqliteq_writer_pragma_acceptance

# 直接跑完整演练，打印节拍并刷新下面的 JSON 证据（保留临时库路径）
.venv/bin/python -m tests.test_sqliteq_writer_pragma_acceptance
```

核心实现与全部断言在 `tests/test_sqliteq_writer_pragma_acceptance.py`，
不修改 `peewee.py` 或 `playhouse/sqliteq.py`；队列约定（QUERY/PAUSE/UNPAUSE、
`AsyncCursor` 回执、暂停期 `WriterPaused`）全部沿用库存实现，只在 Writer 的
每条新连接建立后加了一个验收控制点。

## 演练节拍（与 `sqliteq_writer_pragma_acceptance.json` 的 `timeline` 对应）

1. 临时库建账本表 `maintenance_ledger_entry`；值班读连接先通过 PRAGMA 验收。
2. 启动后台 Writer 第 1 代连接：Writer 线程回读 + 验收方独立复核均为批准值；
   随后第一次写入 `startup-baseline` 的执行连接 id 与受检连接 id 完全一致
   （`writer_generations[0].next_write.binding_match=true`）。
3. `pause()` 关闭第 1 代连接；暂停期间的 `create()` 按队列约定收到
   `WriterPaused`，账本行数不变；验收检查本身只发 `PRAGMA`，不提交业务值。
4. 注入不合格剖面（`foreign_keys=0`、`busy_timeout=123`）后恢复：第 2 代
   新连接的 Writer 回读与验收独立复核都观察到两项不符，裁决 `rejected`；
   闸门关闭该连接、把队列中待办 `bad-resume-pending` 以
   `WriterConnectionRejected` 回执拦截（未执行），Writer 回到暂停，
   后续探针仍得到 `WriterPaused`。
5. 恢复为正确剖面再次恢复：第 3 代连接参数全部符合，裁决 `approved`；
   写入 `good-resume-write`（row id=2）执行在刚通过检查的第 3 代连接上，
   `binding_match=true`。
6. 全新 `sqlite3.connect` 读者核对到且仅到两行：
   `startup-baseline`、`good-resume-write`。

## 反例（`standin_negative_control`）

- 拿值班读连接（PRAGMA 全部正确）冒充 Writer 连接：参数检查通过但连接身份
  绑定失败，裁决 `REJECTED`（`pragma_matches=true, binding_matches=false`）。
- 参数不合格的假连接：PRAGMA 比对即失败，裁决 `REJECTED`。
- 真正的 Writer 连接通过同一道验收（`real_writer_connection_accepted=true`）。

## 证据文件

- `sqliteq_writer_pragma_acceptance.json`：最近一次演练的完整结构化证据
  （连接 `id` / 线程、各代连接的申请参数与两次回读、执行绑定日志、读端
  各阶段行快照、新读者行、待办处理结果、30 项断言与 `overall=PASS`）。
- `rehearsal-transcript.txt`：CLI 演练的逐节拍文字记录与结论。

JSON 中的 `temp_db_path` 指向当次 CLI 运行保留的临时数据库；pytest /
runtests 运行使用各自的临时目录并在结束后清理，但会刷新同一份 JSON。
