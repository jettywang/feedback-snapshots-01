# R074 — 自定义响应媒体部件临时失效时的回退

对应题目 `feedback-20261210-system-storage-400-R074`（Falcon ASGI，基线
`bd1cf94e`）。本目录是可独立复跑的“现场站点 + 修复 + 黑盒验收”包，所有验收
均用真实 uvicorn 回环 HTTP / 原始 socket 实测，回执在
[`evidence/verification.json`](evidence/verification.json)，运行日志在
[`evidence/`](evidence/)。

## 题面机制 → 实现不变量

同一路径 `/reports/{report_id}` 按客户的合法请求返回两种响应：

- 结构化摘要：`?mode=summary` 或 `Accept: application/json` → `resp.media`
  走 Falcon 默认 JSON 处理器，`Content-Type: application/json`；
- 持续下载：`?mode=download`、`Accept` 含 r074 下载类型或
  `application/octet-stream` → `resp.stream` 分块持续下发。

下载生成器有两代，由进程内 `CandidateGate`（现场开关）选择：

| 世代 | 媒体类型 | 字节首标记 |
|---|---|---|
| `legacy`（合法旧内容，回退目标） | `application/vnd.feedback.r074.report+legacy` | `R074-LEGACY/1\n` |
| `candidate`（现场换入的新候选 v2） | `application/vnd.feedback.r074.report+v2` | `R074-V2/2\n` |

修复后的核心不变量：

1. **类型与字节同源绑定**：每次下载先解析出不可变 `Plan`（候选 + 媒体类型 +
   分块画像），响应头 `Content-Type` 与流字节都来自同一个 `Plan`；不存在
   “头部读全局当前类型、正文由另一个候选产生”的路径。
2. **候选失败 → 原进程内回退**：候选在发头之前的 `prepare()` 失败（可注入
   `fail_setup`）时，`CandidateGate.prepare_plan()` 记录失败、跳闸回
   `legacy`，并让当前请求直接由 legacy 完整应答；后续请求同样走 legacy，
   全程同一进程、同一端口、同一 app，不重启。
3. **中途失败不伪造完整交付**：候选在发出部分分块后失败（`fail_after_chunks`）
   时，流以异常终止，Falcon 不会发送干净的结束事件，uvicorn 关闭连接；客户端
   观测到 v2 类型 + v2 标记 + 部分字节 + `RemoteProtocolError`（未收到 chunked
   终止符），服务端任务记为 `failed`、字节数小于完整语料，闸门跳闸；之后新
   请求恢复 legacy 完整交付。
4. **在途旧下载不受切换/失败影响**：切换前已开始的 legacy 下载在 `Plan` 中
   快照了世代与分块画像，切换闸门、候选失败、回退都不会改变它的类型与字节；
   验收 R3 让一个约 3 秒的慢 legacy 下载横跨整个事故序列并逐字节校验。
5. **断连任务两秒内收敛且隔离另一响应**：`DownloadStream` 用 ASGI 原始
   `receive()` 监视 `http.disconnect`；客户端只读首块即关闭后，观察器取消
   生产任务并终结队列，`close()` 幂等取消/等待并注销任务。R6 实测收敛约
   0.01 s（上限 2 s）；随后摘要/健康请求读到的活动任务数为 0，共享标记不会
   被取消/失败的候选污染（R7）。
6. **健康短请求 P99 增幅 < 20%**：健康路径只有一次字典读取与 JSON 序列化，
   核心 Falcon 补丁在成功热路径上零新增开销。`check_r074.py` R8 用 3 轮
   各 1200 次 `/health` 做安静/事故窗口配对测量，取各轮比值中位数判定；
   最近一次 Linux 容器实测中位比值约 1.05。

## 与 Falcon 核心的对应修复

`falcon/asgi/app.py` 的响应渲染段原本在“媒体序列化/处理器解析抛错”后，异常
处理器虽组合了 500/415 错误响应，但发送阶段仍使用渲染前的陈旧局部 `data`
（初始为 `b''`、媒体分支又被赋成 `None`），导致客户端收到
`Content-Length: 0` 的空错误体；若 `Accept` 协商到同一个坏掉的自定义媒体
类型，错误响应还会保留失败候选的 `Content-Type`——正是“候选失败后被报成新
媒体类型、字节却不匹配”的框架级根因。

补丁在渲染 `except` 中、异常处理成功后重新渲染已组合的错误响应；若错误表示
本身也不可序列化，则回退到自洽的最小 JSON 500（状态/类型/字节一致）。回归
测试在 `tests/asgi/test_response_media_asgi.py`
（`test_failed_media_candidate_*` 等 4 例，旧代码下全部失败）。

## 文件

- `r074_pipeline.py`：媒体常量、确定性语料、`Candidate`/`LegacyCandidate`/
  `NewCandidate`、`CandidateGate`（开关、故障注入、熔断回退、计数/事件）、
  `SiteState`（任务登记表与快照）、`ConversionTask`、`DownloadStream`
  （队列生产 + 断连观察 + 幂等收敛）。
- `r074_site.py`：`build_app(state)` Falcon ASGI 应用；路由
  `/health`、`/reports/{report_id}`、`/__r074/state`、`/__r074/control`
  （现场开关/故障注入面板，支持 `switch`/`configure`/`reset`）；
  `python -m experiments.r074_media_fallback` 启动独立 uvicorn 站点。
- `check_r074.py`：10 项黑盒验收（R0–R8，含真实 uvicorn、httpx、原始
  socket、P99 配对测量），写出 `evidence/verification.json`，失败时退出码 1。
- `bench_p99.py`：专注的 `/health` P99 基准（含裸 Falcon 对照）。
- `tests/asgi/test_r074_media_fallback.py`：不绑定端口的快速确定性单测
  （闸门回退、语料一致、中途失败诚实终止、断连收敛、Accept 世代选择）。
- `standalone_smoke.sh`：独立进程启动站点并做 HTTP 冒烟（启动辅助）。

## 复跑方式

仓库虚拟环境已含 `httpx`、`uvicorn`、`pytest`：

```bash
# 快速确定性单测 + Falcon 核心回归
.venv/bin/python -m pytest tests/asgi/test_r074_media_fallback.py \
    tests/asgi/test_response_media_asgi.py -q

# 完整黑盒验收（需要本机允许绑定回环端口）
.venv/bin/python -m experiments.r074_media_fallback.check_r074

# 仅 P99 基准
.venv/bin/python -m experiments.r074_media_fallback.bench_p99

# 独立进程冒烟
bash experiments/r074_media_fallback/standalone_smoke.sh
```

本会话的 macOS Bash 沙箱禁止绑定本地端口（EPERM），因此完整黑盒与冒烟是通过
题目提供的隔离 Linux 实验室容器验证的（工作区挂载为 `/work`，镜像内含
httpx/uvicorn/pytest）：

```bash
python3 .lab/lab.py --seconds 240 -- \
  python -m experiments.r074_media_fallback.check_r074
```

复核者若自行编写更强的独立探针，可直接：

```python
import sys
sys.path.insert(0, 'experiments/r074_media_fallback')
from r074_site import build_app
from r074_pipeline import SiteState
state = SiteState()
app = build_app(state)          # 交给 uvicorn/ASGI 传输
state.gate.switch('candidate')  # 或 state.gate.configure(fail_setup=True, ...)
```

## 最近一次实测结果（Linux 容器，Python 3.13，真实 uvicorn）

`evidence/verification.json`：`all_passed=true`，10/10；R6 收敛 0.010–0.012 s
（限 2 s）；R3 在途 legacy 下载 20494 字节与语料逐字节一致；R5 客户端收到
522/12298 字节后以 `RemoteProtocolError` 终止；R8 三轮中位比值 1.054
（限 1.20）。pytest：`tests/asgi/test_r074_media_fallback.py` 与
`tests/asgi/test_response_media_asgi.py` 合计 27 passed / 3 skipped。
