# Driver Switch Drill（原生监听 ⇄ 轮询 本地演练套件）

一个**零外部依赖、纯 Ruby 标准库**的可本地演练工具，用来演练“服务从 OS 原生文件
监听切回轮询”这一主机安全变更，并让值班人能凭可见证据判断何时恢复对监控的依赖。

它不替换、也不修改仓库里的 `listen` gem，而是用替身（stub）适配器复刻其
原生 / 轮询两类驱动的关键行为，配合虚拟时钟做到完全可重复。

## 与 listen gem 的概念映射

| 演练组件 | 对应 listen gem 概念 |
| --- | --- |
| `Adapters::Native` | `Listen::Adapter::Darwin/Linux/...`（OS 原生事件流） |
| `Adapters::Polling` | `Listen::Adapter::Polling`（按 latency 周期全量重扫） |
| `Controller` FSM | `Listen::FSM` + 主机安全变更流程 |
| `Batch` 完整性 | `Listen::Record#build` 的目录重扫对账 |
| `force_polling` 切换 | `Listen::Adapter.select` 中的 `options[:force_polling]` |
| 盲区 / 缺口 | 原生 `stop` 后到首轮完整轮询之间的事件空窗 |

## 目录结构

```
drill/
├── bin/
│   ├── driver-switch            # CLI 可执行文件（stdlib only）
│   └── drill-walkthrough.sh     # 一键引导演练（含失败/阻断分支）
├── driver_switch/
│   ├── clock.rb                 # 虚拟单调时钟
│   ├── event_source.rb          # 确定性事件流 + 故障注入
│   ├── batch.rb                 # 不可变证据批次
│   ├── ledger.rb                # 只追加、哈希链审计台账
│   ├── coverage.rb              # 水位线覆盖 / 盲区判定
│   ├── store.rb                 # 跨进程派生快照 state.json
│   ├── scenario.rb              # 预置时间线与故障窗口
│   ├── controller.rb            # 状态机 + 四门禁 + 恢复判定
│   ├── cli.rb                   # 命令行入口
│   └── adapters/
│       ├── base.rb
│       ├── native.rb            # 原生替身
│       └── polling.rb           # 轮询替身（含目录级缺口）
├── spec/                        # RSpec 测试（20 例）
└── doc/RUNBOOK.zh.md            # 值班操作手册（中文）
```

## 快速开始

```bash
cd drill
./bin/driver-switch run-drill     # 非交互端到端
./bin/drill-walkthrough.sh        # 分步引导
rspec spec                        # 运行测试
```

产物默认写入 `drill-run/`：

- `ledger.jsonl`：只追加的审计事实源（哈希链，可 `verify`）。
- `state.json`：派生检查点，让每条 CLI 命令能跨进程续跑；删除后可由台账重建认知。

## 设计要点

- **驱动身份可见**：每个批次固化 `driver` 字符串，不靠推断。
- **扫描完整性可见**：`observed/planned/complete/degraded` 逐批次对账。
- **旧批次覆盖可见**：完整轮询批次的水位线达到/超过原生批次才算覆盖。
- **失败隔离**：单目录扫描失败只开该目录缺口并降级，其他目录继续被检查。
- **缺口保留**：失败不回滚健康态，补齐前 `restore` 一律被门禁阻断。
- **防篡改**：台账 SHA-256 哈希链，任何历史改写都能被 `verify` 检出。

## 运行环境

- Ruby >= 2.4（仅用标准库；RSpec 仅测试时需要）。
- 不监听真实端口、不访问网络、不触碰生产目录，可在受限沙箱内运行。
