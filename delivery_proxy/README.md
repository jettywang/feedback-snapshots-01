# 背压感知的 Tornado 转发代理

一个基于 Tornado 协程的 HTTP/1.1 转发进程，核心目标是**按客户真实读取速度**
（而不是源站供给速度）估计长请求耗时，并在客户端停读或路由限速时保持端到端
背压，避免内存膨胀和健康请求被误杀。

## 它解决的问题

朴素实现把「源站已经发来的字节」当成交付进度。于是：

- 运维临时调慢某条路由时，源端接收进度看起来很快，但客户端停读导致真正的
  交付量不再增长；
- 基于源侧速率的 ETA/看门狗会把一条仅仅被限速、或客户端短暂暂停的健康长请求
  判定为超时并提前失败。

本代理把三类字节流和三个时钟严格分开计量。

## 设计要点

### 三类可分辨的字节流

| 指标 | 含义 |
| --- | --- |
| `source_bytes` | 从源站 socket 读到的供给字节 |
| `in_flight_bytes` | 已交给框架/内核、尚未被客户端确认的字节 |
| `delivered_bytes` | 客户端**真正读取**的字节（依据 `TCP_INFO` 的 `tcpi_bytes_acked`） |

`tcpi_bytes_acked` 只在对端确认数据后增长，在环回口上等价于客户端已读。
客户端停读时该计数器停滞，观察器据此切换到 `paused` 阶段；恢复读取后继续增长。
不支持 `TCP_INFO` 的平台上相关字段降级为 `None`，不会崩溃。

### 三个时钟

- `active_seconds`：实际可交付时间，**不含**客户端暂停；
- `paused_seconds`：客户端停读的持续时间；
- `throttled_seconds`：等待路由令牌桶的时间。

ETA 用「剩余字节 ÷ 客户交付速率（按活跃时钟）」计算，暂停不会让进度虚高，
也不会烧 SLA 预算。SLA 看门狗（`sla.py`）只看真实交付速率并带预热窗口，
因此限速或暂停不会让健康长请求提前失败。

### 端到端背压与 12 MiB 上限

- 内部队列 + 在途字节合计超过 `DEFAULT_BUFFER_CAP`（12 MiB）时，新的源站块
  以未完成的 future 挂起，源站读取自然停止；
- 下游 socket 设了较小的 `SO_SNDBUF` 与有界写缓冲，客户端停读时泵在
  `_deliver` 停车，源站供给随之冻结；
- 令牌桶只作用于「向客户端交付」，不影响源站读取。

### 限速与工单

- `ratelimit.py`：每路由一个异步令牌桶，支持热调速，同路由请求公平共享带宽；
- `workorder.py`：工单累计调速期间的**全部**变更事件，跨两次调速后仍能拿到
  完整摘要（事件序列、最低速率、受影响流）。

## HTTP 接口

| 方法与路径 | 作用 |
| --- | --- |
| `POST /__proxy__/control` | 设置路由速率 `{route, rate_bps, burst_bytes, work_order_id?}` |
| `GET  /__proxy__/control` | 查看当前各路由限速配置 |
| `GET  /__proxy__/metrics` | 实时与已结束流的完整指标快照 |
| `POST /__proxy__/workorder` | 开工单 `{route, reason}` |
| `POST /__proxy__/workorder/<id>/close` | 关工单（历史保留） |
| `GET  /__proxy__/workorder/<id>` | 工单完整摘要 |
| 其它任意路径 | 转发到源站 |

请求头 `X-Max-Seconds` 给该流设置 SLA 预算；`X-Work-Order-Id` 把流关联到工单。

## 运行

```bash
# 源站与代理（两个进程）
python -m delivery_proxy.cli origin --port 9001
python -m delivery_proxy.cli proxy --port 9000 \
    --upstream-host 127.0.0.1 --upstream-port 9001

# 终端实时视图
python -m delivery_proxy.cli monitor --proxy-port 9000
```

## 端到端复现与测试

```bash
# 一次性复现整个事故场景（停读、双调速、SLA、12MiB、P95、工单摘要）
python -m delivery_proxy.scenario

# 单元 + 集成测试（16 个）
python -m unittest discover -s delivery_proxy/tests -p 'test_*.py'
```

`delivery_proxy/client.py` 用裸 socket 模拟客户端，`pause_fetch` 会真正停止
`recv` 以制造内核级背压，`slow_fetch` 以固定节奏低速读取。
