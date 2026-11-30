# 原生监听 → 轮询切换 值班操作手册（本地演练版）

> 适用场景：某服务已启用 OS 原生文件监听（fsevent / inotify 一类），因主机安全
> 设置（例如强制 `force_polling`、原生通道被安全策略禁用）需要切回轮询。
> 本手册只使用仓库内的替身（stub）适配器与虚拟时钟，**不接触真实监听进程和生产目录**，
> 可在本机完整演练，再把同样的判定标准搬到真实变更。

## 1. 什么时候才能恢复依赖这份监控

切换会产生一个原生驱动停止后的**盲区（blind window）**。只有当**每一个**被监控目录
同时满足下面四个门禁，才允许把该监控重新作为可依赖的安全证据：

| 门禁 | 字段 | 通过含义 |
| --- | --- | --- |
| 驱动身份 | `driver_identity == polling:stub-rescan/v1` | 当前批次确实由轮询驱动产生，而非残留的原生批次 |
| 扫描完整性 | `scan_integrity == complete` | 本次重扫的文件数与“此刻应见集合”对账一致 |
| 旧批次覆盖 | `old_batches_covered == true` | 切换前的原生批次水位线已被某个**完整**轮询批次达到或超过 |
| 盲区闭合 | `blind_window_closed == true` 且 `open_gap == false` | 盲区（含故障窗口）已被故障恢复后的完整扫描覆盖，无未结缺口 |

任意一项不通过，`restore` 都会被拒绝（退出码 2）。值班人据此判断，而不是凭时间或经验。

## 2. 三个“可见性”如何体现

- **驱动身份**：每个批次都带不可推断的 `driver` 字符串
  （`native:stub-stream/v1` / `polling:stub-rescan/v1`），随证据写入台账。
- **扫描完整性**：批次记录 `observed_files / planned_files / complete / degraded`。
  失败扫描产生 `degraded=true, complete=false` 的批次，且不会覆盖任何旧批次。
- **旧批次覆盖**：基于水位线（`watermark`，批次内最新事件 mtime）。
  规则是“新批次水位线 ≥ 旧批次水位线 **且** 新批次本身完整”，由 `Coverage` 统一计算。

## 3. 重建失败时的行为（关键安全约定）

- 失败目录（演练中的 `svc-a`，t=7..9 注入不可读故障）生成一个**缺口标记（gap）**，
  状态停在 `polling_degraded`，缺口在补齐前一直保留。
- **其他仍可读目录（`svc-b`）不受影响，继续被正常扫描**，其批次依旧 `complete`。
- 故障清除后用 `backfill` 补齐；只有补齐扫描完整、缺口闭合，盲区才算闭合。
- 缺口标记是追加记录（`gap_opened` / `gap_closed`），不会被静默抹掉。

## 4. 标准分步命令（每条都是独立进程，靠 state.json 续跑）

```bash
cd drill
./bin/driver-switch init                       # 初始化台账
./bin/driver-switch native-observe svc-a --tick 4
./bin/driver-switch native-observe svc-b --tick 4
./bin/driver-switch switch --tick 5            # 切轮询，盲区打开
./bin/driver-switch sweep svc-b --tick 6       # 健康轮询
./bin/driver-switch sweep svc-a --tick 6
./bin/driver-switch sweep svc-a --tick 8       # 故障：产生缺口，进入 degraded
./bin/driver-switch sweep svc-b --tick 8       # 同刻 svc-b 仍可读
./bin/driver-switch restore                    # 预期被阻断（exit 2）
./bin/driver-switch clear-fault svc-a --tick 10
./bin/driver-switch backfill svc-a --tick 11   # 补齐，缺口闭合
./bin/driver-switch backfill svc-b --tick 11
./bin/driver-switch backfill svc-a --tick 12
./bin/driver-switch backfill svc-b --tick 12
./bin/driver-switch readiness                  # 四门禁全绿
./bin/driver-switch restore                    # 此时才允许恢复依赖
./bin/driver-switch verify                     # 校验台账哈希链
./bin/driver-switch trajectory                 # 查看完整状态轨迹
```

加 `--json` 可输出机器可读结果，便于接入值班平台或巡检脚本。

## 5. 一键演练

```bash
./bin/drill-walkthrough.sh        # 自动走完上面全部步骤，含失败与阻断分支
./bin/driver-switch run-drill     # 非交互版，直接给最终 verify/status/readiness
```

## 6. 状态轨迹怎么读（值班人判定依据）

台账 `drill-run/ledger.jsonl` 每行一条、只追加、带前后哈希链。事件类型：

- `state_transition`：FSM 状态迁移及原因。
- `batch`：一次驱动产出，含驱动身份、水位线、完整性。
- `gap_opened / gap_closed / gap_retained`：缺口生命周期。
- `driver_stopped / fault_cleared / monitoring_dependency_restored`：关键动作。

健康轨迹形态：

```
native_listening → switch_pending → polling_healthy
（t=8 故障）→ polling_degraded →（补齐）→ polling_healthy → native_restored
```

只有最后出现 `monitoring_dependency_restored / verdict=safe_to_depend`，
且 `verify.ok=true`，才表示可以恢复对这份监控的依赖。

## 7. 防篡改说明

每条记录含上一条的 SHA-256（`prev_hash`）与自身内容哈希（`hash`）。
任何对历史批次或缺口记录的改写，都会在 `verify` 时报
`ok=false, broken_at=<序号>, reason=...`。演练中可手动改一行台账验证该行为。
