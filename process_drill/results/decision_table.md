### 后端：asyncio

| 场景 | 退出码 | 收尾路径 | stdout 完整 | stderr 完整 | 未完成/丢弃内容 | 整段可归档 |
| --- | --- | --- | --- | --- | --- | --- |
| run_process(check=False) | 3 | 正常返回 CompletedProcess | 是 | 是 | 无（两路均完整） | 是 |
| run_process(check=True) | 3 | 抛出 CalledProcessError（output/stderr 已带全量） | 是 | 是 | 无（异常对象携带完整两路） | 是 |
| open_process, drained correctly | 3 | 任务组内两路 async for 到 EOF 后退出 with | 是 | 是 | 无（EOF 后无残留） | 是 |
| open_process, exit-code-only anti-pattern | 3 | 仅凭退出码即归档，未等任何 EOF | 否 | 否 | stdout 0B；stderr 丢 2053B | 不可，反模式命中=是 |
| open_process, cancel after half warning + cleanup | 3 | CancelledError → aclose 受控清理（未走 kill） | 否（未读取） | 否 | 仅恢复半条 2048B，缺 2053B | 否（kill=否，只能存增量） |
| open_process, forced kill on SIGTERM-immune child | -9 | CancelledError → terminate 无效 → kill → wait | 不适用 | 不适用 | 进程被 SIGKILL，未来得及写的内容不可得 | 否（escalated_to_kill=是） |

**独立观察事实的次序**

| 场景 | 实测事件次序 |
| --- | --- |
| run_process(check=False) | run_process 返回 |
| run_process(check=True) | 异常路径收口 |
| open_process, drained correctly | stderr EOF → stdout EOF → 进程结束 |
| open_process, exit-code-only anti-pattern | 进程结束 → 凭退出码归档 |
| open_process, cancel after half warning + cleanup | 读到半条 → 捕获取消 → 清理完成 |
| open_process, forced kill on SIGTERM-immune child | 子进程就绪 → 捕获取消 → SIGTERM → SIGKILL → 清理完成 |

### 后端：trio

| 场景 | 退出码 | 收尾路径 | stdout 完整 | stderr 完整 | 未完成/丢弃内容 | 整段可归档 |
| --- | --- | --- | --- | --- | --- | --- |
| run_process(check=False) | 3 | 正常返回 CompletedProcess | 是 | 是 | 无（两路均完整） | 是 |
| run_process(check=True) | 3 | 抛出 CalledProcessError（output/stderr 已带全量） | 是 | 是 | 无（异常对象携带完整两路） | 是 |
| open_process, drained correctly | 3 | 任务组内两路 async for 到 EOF 后退出 with | 是 | 是 | 无（EOF 后无残留） | 是 |
| open_process, exit-code-only anti-pattern | 3 | 仅凭退出码即归档，未等任何 EOF | 否 | 否 | stdout 0B；stderr 丢 2053B | 不可，反模式命中=是 |
| open_process, cancel after half warning + cleanup | 3 | Cancelled → aclose 受控清理（未走 kill） | 否（未读取） | 否 | 仅恢复半条 2048B，缺 2053B | 否（kill=否，只能存增量） |
| open_process, forced kill on SIGTERM-immune child | -9 | Cancelled → terminate 无效 → kill → wait | 不适用 | 不适用 | 进程被 SIGKILL，未来得及写的内容不可得 | 否（escalated_to_kill=是） |

**独立观察事实的次序**

| 场景 | 实测事件次序 |
| --- | --- |
| run_process(check=False) | run_process 返回 |
| run_process(check=True) | 异常路径收口 |
| open_process, drained correctly | stdout EOF → stderr EOF → 进程结束 |
| open_process, exit-code-only anti-pattern | 进程结束 → 凭退出码归档 |
| open_process, cancel after half warning + cleanup | 读到半条 → 捕获取消 → 清理完成 |
| open_process, forced kill on SIGTERM-immune child | 子进程就绪 → 捕获取消 → SIGTERM → SIGKILL → 清理完成 |
