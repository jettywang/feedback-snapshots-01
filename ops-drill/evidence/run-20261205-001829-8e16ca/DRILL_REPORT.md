# 后台写部分失败演练报告（自动生成）

- run_id: `20261205-001829-8e16ca`
- 开始时间(UTC): `2026-12-04T16:18:30+00:00`
- 临时库根目录: `/tmp/claude-501/fb58424-drill-20261205-001829-8e16ca`
- 证据目录: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58424/workspace/ops-drill/evidence/run-20261205-001829-8e16ca`
- 总断言: 18/18 通过
- 总体结论: **PASS — 演练验证成功**

## 场景A：观察请求先结束，后台稍后成功

- 临时库: `/tmp/claude-501/fb58424-drill-20261205-001829-8e16ca/observe-first/drill.db`
- worker 退出码: `0`
- 观察请求 `OBS-A-001`: 模拟 HTTP 202，结束时读回回执数=0，可见步骤=[]
- 值班恢复(第1次): 判定 `ALREADY_COMPLETE` / 动作 `DO_NOT_RESUBMIT` / 续跑步骤=[]
- 值班恢复(第2次, 幂等验证): 判定 `ALREADY_COMPLETE` / 续跑步骤=[]

| # | 断言 | 结果 | 细节 |
| --- | --- | --- | --- |
| 1 | 观察请求返回202时后台worker仍在运行(请求先结束) | ✅ | observe_rc=0, http=202, worker_poll=None |
| 2 | 观察请求在读回中只看到0条步骤回执(闸门前) | ✅ | receipt_count=0, steps=[] |
| 3 | 闸门打开后后台worker稍后成功跑完4步(exit 0) | ✅ | worker_returncode=0 |
| 4 | 恢复前真实读回：4步业务行与回执全部持久化 | ✅ | states=complete,complete,complete,complete |
| 5 | 同一值班流程判定 ALREADY_COMPLETE 且不续跑任何步骤 | ✅ | verdict=ALREADY_COMPLETE, resumed=[] |
| 6 | 恢复操作未改动任何业务回执(前者不用再提交) | ✅ | digest_before=sha256:4b2c7e4b92cd79509f34f5cc8fe4053fd6c4cd5d8b8f6c4539cf6167c399aee9 digest_final=sha256:4b2c7e4b92cd79509f34f5cc8fe4053fd6c4cd5d8b8f6c4539cf6167c399aee9 |
| 7 | 第二次值班恢复仍为 ALREADY_COMPLETE(幂等) | ✅ | verdict=ALREADY_COMPLETE |
| 8 | 最终业务行与发布预期 Oracle 完全一致 | ✅ | actual=sha256:4b2c7e4b92cd79509f34f5cc8fe4053fd6c4cd5d8b8f6c4539cf6167c399aee9 expected=sha256:4b2c7e4b92cd79509f34f5cc8fe4053fd6c4cd5d8b8f6c4539cf6167c399aee9 |

## 场景B：后台事务被真正中断，同一批准续跑

- 临时库: `/tmp/claude-501/fb58424-drill-20261205-001829-8e16ca/interrupt/drill.db`
- worker 退出码: `-9`（-9 = SIGKILL 真实中断）
- 观察请求 `OBS-B-001`: 模拟 HTTP 202，结束时读回回执数=2，可见步骤=['step-1-security-triage', 'step-2-oncall-assignment']
- 值班恢复(第1次): 判定 `RESUME_SAME_APPROVAL` / 动作 `RESUME_MISSING_STEPS_WITH_SAME_APPROVAL` / 续跑步骤=['step-3-perf-backfill', 'step-4-onboarding-notify']
- 值班恢复(第2次, 幂等验证): 判定 `ALREADY_COMPLETE` / 续跑步骤=[]

| # | 断言 | 结果 | 细节 |
| --- | --- | --- | --- |
| 1 | worker 已进入第3步未提交事务(真实事务阶段) | ✅ | marker_pid=9616, popen_pid=9616 |
| 2 | 中断前观察读回只可见已提交的1、2步(第3步未提交不可见) | ✅ | receipts=['step-1-security-triage', 'step-2-oncall-assignment'] |
| 3 | SIGKILL 前 worker 进程仍存活(中断是外部强杀而非异常返回) | ✅ | poll=None |
| 4 | 后台事务被 SIGKILL 真正中断(returncode=-9) | ✅ | worker_returncode=-9 |
| 5 | 强杀后 SQLite 回滚第3步未提交写：业务行停在1+2步阶段 | ✅ | digest=sha256:058073580ed3ec51d2de14eeefea50624e661ab60a318ef6f0772a8991ed35e4 expected_after_step2=sha256:058073580ed3ec51d2de14eeefea50624e661ab60a318ef6f0772a8991ed35e4, step3_state=missing |
| 6 | 留存回执恰好是第1、2步且均来自 release-worker | ✅ | receipts=['step-1-security-triage', 'step-2-oncall-assignment']; db_files=['drill.db', 'drill.db-journal']; journal_seen_before_kill=['drill.db-journal'] |
| 7 | 同一值班流程判定 RESUME_SAME_APPROVAL 并只续跑缺失的3、4步 | ✅ | verdict=RESUME_SAME_APPROVAL, resumed=['step-3-perf-backfill', 'step-4-onboarding-notify'], approval=APR-20261205-0000 |
| 8 | 续跑回执挂在同一批准下且执行人标记为 oncall-recovery | ✅ | step3_executor=oncall-recovery, step4_executor=oncall-recovery |
| 9 | 恢复后业务行达到与场景A相同的发布终态 Oracle | ✅ | digest=sha256:4b2c7e4b92cd79509f34f5cc8fe4053fd6c4cd5d8b8f6c4539cf6167c399aee9 expected=sha256:4b2c7e4b92cd79509f34f5cc8fe4053fd6c4cd5d8b8f6c4539cf6167c399aee9 |
| 10 | 再次值班恢复不重复写回执(续跑幂等，后者可以继续且不产生重复步) | ✅ | verdict2=ALREADY_COMPLETE, receipt_count=4 |

## 两场景留存比较

- 场景A最终业务摘要: `sha256:4b2c7e4b92cd79509f34f5cc8fe4053fd6c4cd5d8b8f6c4539cf6167c399aee9`
- 场景B最终业务摘要: `sha256:4b2c7e4b92cd79509f34f5cc8fe4053fd6c4cd5d8b8f6c4539cf6167c399aee9`
- 发布预期 Oracle: `sha256:4b2c7e4b92cd79509f34f5cc8fe4053fd6c4cd5d8b8f6c4539cf6167c399aee9`
- 业务行完全一致: **True**；每步回执效果一致: **True**

| 步骤 | A执行人 | B执行人 | A行数 | B行数 | 业务摘要一致 |
| --- | --- | --- | --- | --- | --- |
| step-1-security-triage | release-worker | release-worker | 2 | 2 | ✅ |
| step-2-oncall-assignment | release-worker | release-worker | 2 | 2 | ✅ |
| step-3-perf-backfill | release-worker | oncall-recovery | 2 | 2 | ✅ |
| step-4-onboarding-notify | release-worker | oncall-recovery | 2 | 2 | ✅ |

## 值班判定（同一流程）

- 场景A（观察请求先结束、后台稍后成功）：读回 4 步回执与业务行齐全 → `ALREADY_COMPLETE`，**该事项已完成，不用再提交**；重复执行恢复只会新增审计日志。
- 场景B（后台事务被 SIGKILL 真正中断）：读回仅存 1、2 步回执与业务行，第 3 步未提交写已回滚 → `RESUME_SAME_APPROVAL`，**凭同一批准 `APR-20261205-0000` 续跑第 3、4 步即可继续**，无需新审批；二次恢复确认幂等。
