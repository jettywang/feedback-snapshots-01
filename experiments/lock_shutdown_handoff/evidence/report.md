# 文件锁关停交接试验报告

- 生成时间：2026-12-05T01:47:04
- 运行目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence`
- 驱动命令：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/.venv/bin/python experiments/lock_shutdown_handoff/experiment.py run`
- Worker PID：88524
- Python：3.12.11（macOS-26.5.2-arm64-arm-64bit）
- filelock 版本/位置：`0.1.dev972+g3f769018d` @ `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/src/filelock/__init__.py`
- Worker 退出码：`0`；stderr 长度：`0` 字节

## 结论：PASS（试验按预期完成；其中 1 条受控替身项按设计保留为人工未确认）

交接语义（对照仓库实现）：

- 正常离开上下文：`BaseFileLock.__enter__`/`LockRelease.__exit__` → `LockRelease.release()` → `UnixFileLock._release()` 执行 `fcntl.flock(LOCK_UN)` 并关闭描述符，上下文代次 H1 的 `lock_file_fd` 清空。
- 注册式退出清理：`filelock._core._shutdown` 在导入时 `atexit.register(_release_live_locks)`，退出时遍历 `LIVE_LOCKS`（以 `id(lock)` 为键的弱值字典），对每个同进程对象调用 `BaseFileLock._release_abandoned_holds(exited_only=True)`。
- 真实持有身份：释放判断基于对象自身的 `_holder_id`/`lock_file_fd` 与 `(st_dev, st_ino)` 描述符身份；路径注册表仅在 `registry[key] == self._holder_id` 时摘除（`_core/_release.py` 的 `_drop_registry_entry`）。因此 H1 正常释放后，同路径新取得的 H2 是另一身份，退出清扫不会按路径误清 H2，也不会把 H1 再清一次。
- 故障隔离与确认账：本试验的注册式台账对每个目标先做身份/状态快照，再调用同一退出清理入口；替身报错被单项捕获并写入 `ledger.json` 的 `human_unconfirmed`，清扫继续处理后续 H3。

## 目标与资源标识

| 键 | 角色 | 路径/资源引用 | holder 身份 | 代次令牌 | fd | dev,inode | 台账状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `old-same-path-h1` | real-lock | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/same-path.lock` | `4388715408` | `gen-old-h1-e770f028` | 4 | 16777230,628949121 | `already-released-before-sweep` |
| `new-same-path-h2` | real-lock | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/same-path.lock` | `4376434144` | `gen-new-h2-adcaa0ec` | 4 | 16777230,628949121 | `confirmed-released` |
| `sibling-q-h3` | real-lock | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/sibling-other.lock` | `4390518560` | `gen-sibling-h3-3b5f34f7` | 5 | 16777230,628949123 | `confirmed-released` |
| `failing-double-d1` | release-double | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/controlled-double.lock` | `double:failing-double-d1` | `token-double-77931ffa` | — | — | `unconfirmed` |

## 核验项

| 检查 | 结果 | 证据摘要 |
| --- | --- | --- |
| `phase-sequence` | ✅ | `{"observed": ["1-normal-context-exit", "2-reacquire-same-path", "3-controlled-error", "4-registered-sweep"], "expected": ["1-normal-context-exit", "2-reacquire-same-path", "3-controlled-error", "4-registered-sweep"]}` |
| `resource-identities-captured` | ✅ | `{"old-h1": {"holder_id": 4388715408, "generation_token": "gen-old-h1-e770f028", "path": "/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/l...` |
| `same-path-reacquire-has-new-identity` | ✅ | `{"path": "/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/same-path.lock", "old_holder_id": 4388715408, "new_holder_id": 4376434144,...` |
| `sibling-uses-a-distinct-path` | ✅ | `{"same_path": "/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/same-path.lock", "sibling_path": "/Users/apple/Documents/用户反馈项目/run-c...` |
| `old-h1-physical-release-exactly-once-in-context` | ✅ | `{"count": 1, "actors": ["normal-context-exit"], "seqs": [11]}` |
| `new-h2-physical-release-exactly-once-by-ledger` | ✅ | `{"count": 1, "actors": ["handoff-ledger"], "seqs": [41]}` |
| `sibling-h3-physical-release-exactly-once-by-ledger` | ✅ | `{"count": 1, "actors": ["handoff-ledger"], "seqs": [57]}` |
| `old-h1-is-never-cleaned-again` | ✅ | `{"total_backend_release_calls_tagged_old_holder": 1}` |
| `real-atexit-sweep-visits-all-retained-objects` | ✅ | `{"visited_holder_ids": [4376434144, 4388715408, 4390518560], "expected_holder_ids": [4376434144, 4388715408, 4390518560]}` |
| `ledger-marks-old-as-already-released-by-identity` | ✅ | `{"status": "already-released-before-sweep", "disposition": "identity/state check found no live descriptor for this holder; the registered sweep issued no release call"}` |
| `ledger-confirms-new-and-sibling` | ✅ | `{"new": "confirmed-released", "sibling": "confirmed-released"}` |
| `controlled-double-is-booked-unconfirmed-for-human` | ✅ | `{"status": "unconfirmed", "error_type": "__main__.ControlledReleaseError", "resource_ref": "double://release-target/controlled-double.lock?id=ctrl-0315db50", "human_action_present": true}` |
| `ledger-has-exactly-one-unconfirmed-item` | ✅ | `{"counts": {"already-released-before-sweep": 1, "confirmed-released": 2, "unconfirmed": 1}}` |
| `sweep-continues-to-sibling-after-double-error` | ✅ | `{"double_error_seq": 52, "sibling_begin_seq": 54, "sibling_end_seq": 65}` |
| `os-probe-same-path-free` | ✅ | `{"path": "/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/same-path.lock", "free": true, "probe_fd": 3, "fd_identity": {"fd": 3, "st...` |
| `os-probe-sibling-path-free` | ✅ | `{"path": "/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/sibling-other.lock", "free": true, "probe_fd": 3, "fd_identity": {"fd": 3,...` |
| `worker-self-checks-passed` | ✅ | `{"worker_ok": true, "failed": []}` |
| `worker-stderr-clean` | ✅ | `{"stderr_bytes": 0, "stderr_tail": ""}` |

## 人工遗留项（真正未确认）

- **failing-double-d1 / 受控错误释放替身 D1**：状态 `unconfirmed`
  - 资源：`double://release-target/controlled-double.lock?id=ctrl-0315db50`
  - 错误：`__main__.ControlledReleaseError` — CONTROLLED_RELEASE_DOUBLE_FAILURE: release double for double://release-target/controlled-double.lock?id=ctrl-0315db50 failed on attempt 1 (injected by the handoff experiment)
  - 处置要求：释放替身报错且未取得后端确认；人工核对该资源的真实持有身份与 OS 锁状态后，再决定手工释放或重启持有进程；本项不得自动标记为已释放。

## 实际调用时间线（节选）

```jsonl
{"seq": 3, "t_ms": 33.574, "kind": "phase", "phase_id": "1-normal-context-exit"}
{"seq": 7, "t_ms": 34.076, "kind": "resource-acquired", "key": "old-same-path-h1"}
{"seq": 9, "t_ms": 34.129, "kind": "method-call", "method": "LockRelease.__exit__", "actor": "normal-context-exit", "holder_id": 4388715408, "fd": 4}
{"seq": 11, "t_ms": 34.182, "kind": "method-call", "method": "UnixFileLock._release", "actor": "normal-context-exit", "holder_id": 4388715408, "fd": 4}
{"seq": 20, "t_ms": 34.303, "kind": "phase", "phase_id": "2-reacquire-same-path"}
{"seq": 24, "t_ms": 34.572, "kind": "resource-acquired", "key": "new-same-path-h2"}
{"seq": 28, "t_ms": 34.871, "kind": "resource-acquired", "key": "sibling-q-h3"}
{"seq": 30, "t_ms": 34.898, "kind": "phase", "phase_id": "3-controlled-error"}
{"seq": 31, "t_ms": 34.926, "kind": "controlled-double-registered"}
{"seq": 33, "t_ms": 34.953, "kind": "phase", "phase_id": "4-registered-sweep"}
{"seq": 35, "t_ms": 34.979, "kind": "registered-sweep-start", "actor": "handoff-ledger"}
{"seq": 36, "t_ms": 34.991, "kind": "sweep-target-begin", "key": "old-same-path-h1"}
{"seq": 37, "t_ms": 35.004, "kind": "sweep-target-end", "key": "old-same-path-h1", "status": "already-released-before-sweep"}
{"seq": 38, "t_ms": 35.014, "kind": "sweep-target-begin", "key": "new-same-path-h2"}
{"seq": 39, "t_ms": 35.026, "kind": "method-call", "method": "BaseFileLock._release_abandoned_holds", "actor": "handoff-ledger", "holder_id": 4376434144, "fd": 4}
{"seq": 41, "t_ms": 35.061, "kind": "method-call", "method": "UnixFileLock._release", "actor": "handoff-ledger", "holder_id": 4376434144, "fd": 4}
{"seq": 48, "t_ms": 35.157, "kind": "sweep-target-confirmed", "key": "new-same-path-h2"}
{"seq": 49, "t_ms": 35.166, "kind": "sweep-target-end", "key": "new-same-path-h2", "status": "confirmed-released"}
{"seq": 50, "t_ms": 35.174, "kind": "sweep-target-begin", "key": "failing-double-d1"}
{"seq": 51, "t_ms": 35.184, "kind": "double-release-call", "key": "failing-double-d1"}
{"seq": 52, "t_ms": 35.72, "kind": "sweep-target-unconfirmed", "key": "failing-double-d1"}
{"seq": 53, "t_ms": 35.745, "kind": "sweep-target-end", "key": "failing-double-d1", "status": "unconfirmed"}
{"seq": 54, "t_ms": 35.756, "kind": "sweep-target-begin", "key": "sibling-q-h3"}
{"seq": 55, "t_ms": 35.769, "kind": "method-call", "method": "BaseFileLock._release_abandoned_holds", "actor": "handoff-ledger", "holder_id": 4390518560, "fd": 5}
{"seq": 57, "t_ms": 35.801, "kind": "method-call", "method": "UnixFileLock._release", "actor": "handoff-ledger", "holder_id": 4390518560, "fd": 5}
{"seq": 64, "t_ms": 35.891, "kind": "sweep-target-confirmed", "key": "sibling-q-h3"}
{"seq": 65, "t_ms": 35.9, "kind": "sweep-target-end", "key": "sibling-q-h3", "status": "confirmed-released"}
{"seq": 66, "t_ms": 36.461, "kind": "registered-sweep-end"}
{"seq": 84, "t_ms": 37.17, "kind": "worker-self-check"}
{"seq": 87, "t_ms": 37.484, "kind": "method-call", "method": "BaseFileLock._release_abandoned_holds", "actor": "backend-exit-cleanup", "holder_id": 4388715408, "fd": null}
{"seq": 91, "t_ms": 37.552, "kind": "method-call", "method": "BaseFileLock._release_abandoned_holds", "actor": "backend-exit-cleanup", "holder_id": 4376434144, "fd": null}
{"seq": 95, "t_ms": 37.604, "kind": "method-call", "method": "BaseFileLock._release_abandoned_holds", "actor": "backend-exit-cleanup", "holder_id": 4390518560, "fd": null}
{"seq": 99, "t_ms": 37.679, "kind": "post-backend-atexit-observer", "live_locks": [{"registry_key": 4388715408, "holder_id": 4388715408, "creator_pid": 88524, "held": false, "path": "/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/same-path.lock"}, {"registry_key": 4376434144, "holder_id": 4376434144, "creator_pid": 88524, "held": false, "path": "/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/same-path.lock"}, {"registry_key": 4390518560, "holder_id": 4390518560, "creator_pid": 88524, "held": false, "path": "/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58474/workspace/experiments/lock_shutdown_handoff/evidence/locks/sibling-other.lock"}]}
```

## 复现方式

```sh
# 仓库根目录下，使用已安装 editable filelock 的虚拟环境
.venv/bin/python experiments/lock_shutdown_handoff/experiment.py run

# 或运行仓库内的自动化复核用例
.venv/bin/python -m pytest -q -o addopts= tests/core/test_shutdown_handoff_ledger.py
```

产物：`trace.jsonl`（全部调用与资源标识）、`ledger.json`（确认账）、`worker_result.json`（进程内自检）、`verification.json`（驱动独立核验）、`transcript.txt`（完整文字记录）、`report.md`（本报告）。

