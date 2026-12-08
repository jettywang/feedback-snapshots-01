# WAL 切换演练验收报告

- 生成时间：2026-12-08T20:54:47.848+00:00
- 工作目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261209-0000-system-storage/jobs/74847/workspace/field_drill_work`
- 结论：**✅ 全部通过**（17/17 项检查通过）

## 逐库核对

| 库 | 真实 PRAGMA | 回执状态 | 旧快照读取 | 重开当前值 | 写入编号 | 小读 max / 小写 max |
| --- | --- | --- | --- | --- | --- | --- |
| site-a | `wal` (header 2,2) | confirmed | {'value': 'gen-1', 'gen': 1} / 同事务复读 {'value': 'gen-1', 'gen': 1} | {'value': 'gen-3', 'gen': 3} | indep-site-a-001, seed-site-a-001, snap-site-a-001 | 读 0.034ms / 写 0.148ms (CLI 6.21ms) |
| site-b | `wal` (header 2,2) | confirmed | {'value': 'gen-1', 'gen': 1} / 同事务复读 {'value': 'gen-1', 'gen': 1} | {'value': 'gen-3', 'gen': 3} | indep-site-b-001, seed-site-b-001, snap-site-b-001 | 读 0.091ms / 写 0.133ms (CLI 5.68ms) |

## 检查明细

- ✅ `pragma_wal_site-a`：fresh PRAGMA journal_mode='wal' header=(2,2)
- ✅ `sqlite_utils_sees_wal_site-a`：sqlite-utils Database.journal_mode='wal'; marker={'key': 'marker', 'value': 'gen-3', 'gen': 3}
- ✅ `receipt_confirmed_site-a`：receipt state=confirmed receipt_id=rcpt-fa8151cbfd014d25
- ✅ `busy_then_confirmed_site-a`：attempt errors included lock/busy=True; successful attempt=True; attempts=3
- ✅ `writes_exactly_once_site-a`：expected=['seed-site-a-001', 'indep-site-a-001', 'snap-site-a-001'] observed=['indep-site-a-001', 'seed-site-a-001', 'snap-site-a-001'] missing=[] duplicated=[] unexpected=[]; live_marker={'value': 'gen-3', 'gen': 3} expected_final={'value': 'gen-3', 'gen': 3}
- ✅ `old_snapshot_vs_current_site-a`：old={'value': 'gen-1', 'gen': 1} (held-tx reread {'value': 'gen-1', 'gen': 1}); mid={'value': 'gen-2', 'gen': 2} (reread {'value': 'gen-2', 'gen': 2}); current={'value': 'gen-3', 'gen': 3}
- ✅ `small_read_under_200ms_site-a`：app-read gate max=0.034ms p95=0.03ms median=0.004ms (raw+sqlite-utils, threshold 200ms); sqlite3 CLI max=6.206ms (startup included, evidence only); sqlite_utils_error=None; cli_error=None
- ✅ `small_write_under_200ms_site-a`：small-write (latency_probe insert/update) max=0.148ms p95=0.112ms median=0.082ms (threshold 200ms); write_error=None
- ✅ `pragma_wal_site-b`：fresh PRAGMA journal_mode='wal' header=(2,2)
- ✅ `sqlite_utils_sees_wal_site-b`：sqlite-utils Database.journal_mode='wal'; marker={'key': 'marker', 'value': 'gen-3', 'gen': 3}
- ✅ `receipt_confirmed_site-b`：receipt state=confirmed receipt_id=rcpt-0c10b3ba39e64dec
- ✅ `crash_receipt_gap_reconciled_site-b`：recovery=wal_durable_without_confirmed_receipt previous=switching; reconcile_attempt=True; fault_event=True
- ✅ `writes_exactly_once_site-b`：expected=['seed-site-b-001', 'indep-site-b-001', 'snap-site-b-001'] observed=['indep-site-b-001', 'seed-site-b-001', 'snap-site-b-001'] missing=[] duplicated=[] unexpected=[]; live_marker={'value': 'gen-3', 'gen': 3} expected_final={'value': 'gen-3', 'gen': 3}
- ✅ `old_snapshot_vs_current_site-b`：old={'value': 'gen-1', 'gen': 1} (held-tx reread {'value': 'gen-1', 'gen': 1}); mid={'value': 'gen-2', 'gen': 2} (reread {'value': 'gen-2', 'gen': 2}); current={'value': 'gen-3', 'gen': 3}
- ✅ `small_read_under_200ms_site-b`：app-read gate max=0.091ms p95=0.033ms median=0.003ms (raw+sqlite-utils, threshold 200ms); sqlite3 CLI max=5.68ms (startup included, evidence only); sqlite_utils_error=None; cli_error=None
- ✅ `small_write_under_200ms_site-b`：small-write (latency_probe insert/update) max=0.133ms p95=0.101ms median=0.076ms (threshold 200ms); write_error=None
- ✅ `main_file_only_copy_misses_wal_tail_site-b`：main-only copy reads marker={'value': 'gen-1', 'gen': 1} write_ids=['seed-site-b-001'] (frozen stale main); observation={'value': 'gen-1', 'gen': 1} vs live-at-time={'value': 'gen-2', 'gen': 2}; error=None

## 判据映射

- 第一库长读事务期间切换：pragma 报 `database is locked`，回执如实记录 `busy`；读者退出后重试切换并 `confirmed`。
- 第二库切换已在数据库层生效、确认回执未写即进程退出（rc=137）：重开真实 `PRAGMA journal_mode=wal`，重试仅补回执（`reconciled`）。
- 旧读者持有快照期间的独立写入：WAL 下写提交成功，同事务旧读者仍读 `gen-1`/`gen-2`，新连接读当前 `gen-2`/`gen-3`。
- 已确认写入：`write_log.write_id` 主键去重，期望编号各恰好一行，无缺失、无重复、无多余。
- 主文件落后于 WAL：仅复制主文件得到冻结旧值 `gen-1`（只有 seed 行），现场经 SQLite 读取可见 WAL 内已确认写入。
- 健康小读/小写 SLO：应用栈小读（sqlite3 直连 + sqlite-utils 点读）与专用探针表小写采样，单次最大均 < 200 ms；sqlite3 CLI 采样含进程启动，仅作旁证。
