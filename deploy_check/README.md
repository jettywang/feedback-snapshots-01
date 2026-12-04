# deploy_check/ —— 配置锁定可复跑部署检查（FB-20261205-WORK-58444）

针对 `dry-configurable` 快照 `1eef086` 的部署运维交付物。回答一个矛盾：
**运维手册称配置启动后锁定，但运行统计仍使用其中一个可更新对象。**
本目录用一个可复跑的演练把“锁到底包含哪些操作”固化为 20 个可执行检查点，
并给出值班检查单，区分“可在线调整”与“必须重部署”。

## 文件

- `lock_boundary.rb` — 参考接入（被检对象）：
  `GatewayService`（`include Dry::Configurable`）含
  - `runtime_stats`：获准在锁定后继续使用的 `RuntimeStatistics` 活对象（默认自定义对象、
    不声明 `mutable`，因此相同默认的所有实例共享同一引用）；
  - `security`：启动批准的嵌套安全配置（`mode` / `approval_id` / `min_tls_version`）；
  - `StatsReader` / `SecurityReader`：两个读取者；`TemporaryProbe`：一次临时对象更新载荷。
- `deployment_drill.rb` — 演练执行器与报告：`DeploymentLockCheck::Drill.run`
  返回 `Report`（`#passed?` / `#text`）；直接运行时打印报告并以退出码 0/1 表示成败。
- `run_drill.sh` — 一键复跑入口（优先 `.feedback/bundle-env`，回退系统 Ruby）。
- `deployment_lock_drill_spec.rb` 的镜像在
  `spec/integration/dry/configurable/deployment_lock_drill_spec.rb`，
  与脚本共用同一套演练逻辑。
- `ONCALL_CHECKLIST.zh-CN.md` — **值班检查单 + 锁定操作矩阵 + 异常判读表**（主文档）。
- `drill-sample-output.txt` — 一次真实通过的完整输出样本（20/20 PASS）。

## 快速复跑

```sh
# 从仓库根目录
./deploy_check/run_drill.sh
# 或
.feedback/bundle-env exec ruby deploy_check/deployment_drill.rb
# 或 RSpec 镜像
.feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null \
  -r ./spec/spec_helper \
  spec/integration/dry/configurable/deployment_lock_drill_spec.rb
```

预期末尾：`RESULT: ALL CHECKS PASSED (20/20)`，退出码 0。
无网络、无端口、无外部服务；Ruby >= 3.3（实测 Ruby 4.0.7），依赖由 `.feedback/vendor` 固定。

## 检查点分组

- `LOCK-01/02/08/09/10`：声明关闭标志、嵌套 Config 递归冻结、值对象默认不冻结、
  `freeze_values: true` 对照、拒绝写入后引用不变。
- `LOCK-03..07`：五种直接/批量赋值入口全部抛 `Dry::Configurable::FrozenConfigError`。
- `DRILL-01..06`：两个读取者同源、一次临时探针更新、统计值与安全批准值的真实读值核对。
- `DEFAULT-01..04`：使用相同默认的既有实例共享统计对象、安全基线一致、同样受锁、能读到更新。

## 负面对照（检查有效性自检）

把 `deployment_drill.rb` 与 `lock_boundary.rb` 复制到临时目录，
将其中的 `finalize!` 调用替换为空操作后运行：报告为 `CHECKS FAILED (4/20)`、退出码 1
（锁定缺失时写入被允许，甚至会替换统计对象引用）。说明检查对“声称已锁定但实际未锁定”
的部署状态有判别力，而不是恒真脚本。
