# AnyIO 子进程接入演练（发布自检，全程不访问网络）

面向发布岗的可重复演练：用 AnyIO 启动一个**纯本地、不联网**的程序，
stdout 给自动化消费，stderr 承载一条完整告警给值班归档。演练对照
`run_process` 与 `open_process` 两种真实接法，并分别在 **asyncio** 与
**Trio** 后端核对行为。

## 背景问题

一次运行中子进程已退出，但消费方只读到一条告警的上半段。根因在于把三个
**相互独立的观察事实**当成了一件事：

1. **进程结束**：`process.wait()` 返回 / `returncode` 不再为 `None`。
2. **stdout 到 EOF**：在该流上 `receive()` 抛出 `EndOfStream`。
3. **stderr 到 EOF**：同上，但是另一条独立的流。

进程退出只代表不会再有*新的*写入，并不代表父进程已经把管道里**已缓冲但未读**
的数据读完。EOF 才是“这一路没有更多数据”的唯一证据，而且两路 EOF 各自独立。

## 文件

| 路径 | 作用 |
| --- | --- |
| `child.py` | 本地夹具：交错写两路，输出一条 4101 字节完整告警，退出码 `3` |
| `child_long.py` | 本地夹具：打印 READY 后忽略 SIGTERM 常驻，用于强制 kill 路径 |
| `drill.py` | 六个场景的演练主体，输出带单调时钟事件序列的 JSON |
| `make_table.py` | 从两份 JSON 渲染发布岗决策表 `results/decision_table.md` |
| `results/<backend>.json` | 本机实测原始结果（事件级证据） |
| `results/decision_table.md` | 由本机结果填写的决策表 |

## 复现步骤

```bash
.venv/bin/python process_drill/drill.py asyncio
.venv/bin/python process_drill/drill.py trio
.venv/bin/python process_drill/make_table.py
```

夹具只用标准库做内存/管道写入，无任何 socket 调用。

## 六个场景

1. `run_process(check=False)`：整段归档的基准接法。
2. `run_process(check=True)`：非零退出抛 `CalledProcessError`，全量两路挂在异常对象上。
3. `open_process` 正确排干：任务组并发把两路 `async for` 读到 EOF。
4. `open_process` 反模式：拿到退出码就把两路存作“完整记录”。
5. `open_process` 读到半条告警后取消，再做受控清理（子进程自然退出）。
6. `open_process` 取消一个忽略 SIGTERM 的常驻进程，验证升级到 SIGKILL 的清理。

## 归档时点判定（核心结论）

**整段归档（whole archive）能确认的时点**

- 仅当某一路的 `receive()` 已抛出 `EndOfStream`，该路才可标记为完整。
- 两路都要完整，必须**分别**看到 stdout EOF 与 stderr EOF。
- `run_process` 把这件事封装好了：它在任务组里并发排干两路，
  只有两路 `async for` 都因 EOF 结束、且 `process.wait()` 已返回后，
  `async with` 才退出并返回 `CompletedProcess`。因此它返回（或抛
  `CalledProcessError`）的那一刻，整段归档才可确认。
- 手写 `open_process` 时，必须自己用任务组排干两路并等到各自 EOF；
  在两路 EOF 之前，任何“完整”标记都不成立。

**增量记录（incremental record）能确认的时点**

- 每收到一个 chunk（`receive()` 正常返回字节），这一段字节本身即可作为
  增量落盘，时点就是该 chunk 返回之时。
- 但增量流必须标记为**未闭合/partial**，直到该路 EOF 出现才能翻成 complete。
- 场景 5 证明：取消后手里只有 2048/4101 字节，这部分作为增量是真实可靠的，
  但绝不能当作完整告警归档。

## 反模式如何被本演练识别

“只因拿到退出码便把两路都存作完整记录”的实现，在场景 4 被明确击中：

- 退出码确为 `3`（进程确实结束了）；
- 但归档时 stdout 为 0 字节、stderr 只有 2048 字节，缺 2053 字节；
- 与夹具的完整常量逐字节比对，两路均不匹配，`anti_pattern_detected = true`；
- 事件序列里只有 `process_exit → 凭退出码归档`，**没有任何 EOF 事件**，
  这就是把“进程结束”误当“两路读完”的直接证据。

## 后端差异（本机实测）

- 取消异常类型不同：asyncio 为 `CancelledError`，Trio 为 `Cancelled`。
  可移植代码应通过 `anyio.get_cancelled_exc_class()` 取得，不要硬编码类型。
- 两后端在正确排干场景都观察到 EOF 先于/独立于进程结束被记录，
  chunk 与 EOF 的具体先后顺序由调度决定（两份 JSON 的顺序略有差异），
  但“EOF 与进程结束是独立事实”这一结论在两端一致。
- 强制清理后回收的退出码在两端都是 `-9`（被 SIGKILL 终止）。
- 重要实现差异：asyncio 后端的 `Process.aclose()` 先关闭管道再 `wait()`，
  **不主动发信号**，依赖对端因管道关闭收到 SIGPIPE 而退出；Trio 后端在
  `wait()` 失败时会主动 `kill()`。因此对一个忽略 SIGTERM、又不再写管道的
  常驻进程，仅靠 asyncio 的 `aclose()` 可能永久挂起。场景 6 因此采用显式、
  跨后端确定的 `terminate() → wait → kill() → wait()` 受控收尾序列，
  而不是把回收希望寄托在 `aclose()` 的隐式行为上。

## 发布岗判定规则（一句话）

> 退出码回答“程序怎么结束的”；每一路的 EOF 才回答“这一路的数据读全了吗”。
> 整段归档等两路 EOF，增量记录按 chunk 实时落但保持 partial，取消/被 kill
> 的运行永远只能保留增量，不得升级为完整记录。
