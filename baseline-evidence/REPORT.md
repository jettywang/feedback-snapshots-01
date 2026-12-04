# 锁标记归属基线证据报告

- 运行时间（UTC）：2026-12-04T19:47:46+00:00
- 当前节点身份 `host_name()`：`swappleMBP.lan`
- 解释器：Python 3.12.11（darwin）
- 证据目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58475/workspace-002/baseline-evidence/run-20261204-194746-78052`

## 结论一览

| 材料组 | 记录 PID | 记录归属 host | 系统探测（alive / current_start） | 诊断判定 | 待复核 |
| --- | --- | --- | --- | --- | --- |
| A 同号·当前节点真实持有 | 78054 | `swappleMBP.lan` | True / `1796413666420208` | `confirmed_local_holder` | 否 |
| B 同号·外节点归属（同一 PID） | 78054 | `baseline-peer-node-07` | True / `1796413666420208` | `foreign_node_owner` | 否 |
| C 当前节点·缺进程代次 | 78056 | `swappleMBP.lan` | True / `1796413666466994` | `local_generation_unconfirmed` | 是 |
| D 当前节点·持有者已退出 | 78057 | `swappleMBP.lan` | False / `None` | `local_owner_not_running` | 是 |

## 同号而归属不同的两组本地材料

材料 A（`01-same-pid-current-node/lock.mark`）由本节点上的真实持锁子进程 PID 78054 经 `MarkerSoftFileLock` 写入：host 等于当前节点身份，进程存活且 start 代次令牌与系统读取一致，诊断判定 `confirmed_local_holder`——真实持有归当前节点有 host、liveness、generation 三重证据。

材料 B（`02-same-pid-foreign-node/lock.mark`）记录同一个 PID 78054，但 host 为 `baseline-peer-node-07`、start 为另一代次值。归属以标记记录的主机/命名空间为准；即使本机探测到同号 PID 存活，诊断仍判定 `foreign_node_owner`，并把本机同号 PID 的探测结果写进证据原因。

## 受控探测无法确认

对材料 A 注入受控探测（`controlled probe unavailable for pid 78054: process identity query suppressed by baseline drill`）后，同一标记的判定变为 `identity_probe_inconclusive` 且 `review_required=true`：探测拿不到进程身份时报告保留未知并解释原因，不猜测归属。材料 C 是真实的证据缺口：标记缺少 `start` 代次字段，尽管目标 PID 78056 存活，仍无法排除重启后 PID 被重新分配，判定 `local_generation_unconfirmed`，列入待复核。

## 读报前后现场状态对照

诊断 API 与 CLI 读取前后对 `share/` 全量清单（dev/inode/mtime/ctime/sha256）比对：**完全一致——读报过程未创建或改动任何标记**。

| 文件 | 前 sha256 | 后 sha256 | inode 一致 |
| --- | --- | --- | --- |
| `01-same-pid-current-node/lock.mark` | `c4b1aafee1e1db41087d` | `c4b1aafee1e1db41087d` | 是 |
| `02-same-pid-foreign-node/lock.mark` | `6f87145a9b73c9601929` | `6f87145a9b73c9601929` | 是 |
| `03-local-missing-generation/lock.mark` | `00b46015743f6f0d16cb` | `00b46015743f6f0d16cb` | 是 |
| `04-local-dead-owner/lock.mark` | `aeafe514fd39ec2490e6` | `aeafe514fd39ec2490e6` | 是 |

## 现有取锁方式的现场对照

- 对真实持有材料 A 执行 `MarkerSoftFileLock(...).acquire(timeout=0.8)`：`timed_out=True`（Timeout: The file lock '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58475/workspace-002/baseline-evidence/run-20261204-194746-78052/share/01-same-pid-current-node/lock.mark' could not be acquired.，耗时 0.801s），尝试前后标记清单一致（`marker_unchanged=True`）——用取锁方式排查会真实进入锁争用。
- 对材料 D 的副本执行同样的取锁：库判定原持有者 PID 78057 已退出并执行 stale 接管，标记 inode 由 629901648 变为 629901649、内容改写为驱动进程 PID 78052 的记录（`marker_replaced=True`，`held_by_us=True`），释放后标记被删除（`marker_removed_on_release=True`）。这证明取锁式排查会接管/建立文件标记；只读入口不做任何这类动作。

## 自检结果

| 检查项 | 结果 | 观测 |
| --- | --- | --- |
| A 真实持有归当前节点 | PASS | `confirmed_local_holder` |
| B 同号不同归属判为外节点 | PASS | `foreign_node_owner` |
| C 缺代次证据保留复核 | PASS | `local_generation_unconfirmed` |
| D 已退出持有者标记为 stale 候选 | PASS | `local_owner_not_running` |
| 受控探测无法确认保留未知 | PASS | `identity_probe_inconclusive` |
| CLI 与 API 结论一致 | PASS | `{"/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58475/workspace-002/baseline-evidence/run-20261…` |
| 读报前后现场标记完全相同 | PASS | `[]` |
| 旧取锁对活持有者超时且不改标记 | PASS | `{"timed_out": true, "error": "Timeout: The file lock '/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/…` |
| 旧取锁对死标记发生接管改写 | PASS | `{"acquired": true, "marker_replaced": true, "marker_removed_on_release": true}` |

> 注：上表的存活探测取自脚本运行期间的辅助进程；驱动结束时回收这些进程，`diagnostics/report.json` 与本报告冻结了当时的判定。重新运行脚本会生成全新 PID 的材料与新的 run 目录。

## 复现方式

```bash
.venv/bin/python tasks/lock_ownership_baseline.py
.venv/bin/python -m filelock.diagnose --json --recursive baseline-evidence/<run>/share
```

诊断入口只使用 `lstat` 与 `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` 读取，不导入取锁/恢复路径，因此不会创建、接管或删除标记。
