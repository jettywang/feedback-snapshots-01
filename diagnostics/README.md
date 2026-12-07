# RequestStore nil 取值诊断

用于支持台复核“允许为 nil 的对账结果”到底属于哪一种情况：已有 nil 命中、
真实生成后保存，还是生成抛错因而从未写回。只使用 RequestStore 的公开入口
（`store`、`store=`、`fetch`、`write`、`delete`、`exist?`、`read`），不修改
`lib/` 下任何实现。

## 运行

```sh
.feedback/bundle-env exec ruby diagnostics/nil_fetch_diagnostic.rb
```

退出码为 0 表示 32 项断言全部通过；任一预期不成立时脚本打印 FAIL 并以 1 退出。

同一时间线也作为回归用例接入测试套件：

```sh
.feedback/bundle-env exec ruby -Ilib -Itest -r ./test/test_helper test/nil_fetch_diagnostic_test.rb
```

## 五个阶段

| 阶段 | 场景 | 外层生成器 | 内层生成器 | 写入 | 结论 |
| --- | --- | --- | --- | --- | --- |
| 1 | 内层已有 nil，外层无键 | 1 | 0 | outer=1, inner=0 | 内层命中已有 nil；外层算出 nil 后保存 |
| 2 | 删除内层 nil 后重新取 | 1 | 1 | outer=1, inner=1 | 内层真实重算并写回；外层同时保存 |
| 3 | 内层第二次生成抛错 | 1 | 1（抛错） | outer=0, inner=0 | 异常退出，两份 store 都未写回；当前 store 已恢复为外层 |
| 4 | 异常处理后重取外层 | 1 | 1 | outer=1, inner=1 | 外层是真实 MISS，重新生成并成功保存 |
| 5 | 对照：外层无键且成功生成 | 1 | 0 | outer=1, inner=0 | 生成对象以同一 oid 写回外层 |

脚本同时按调用顺序打印两份 store 上的 `key?`、`read`、`write`、`delete`
事件，并在每阶段结束通过公开入口复核 `exist?`/`read`。

## 为什么不能只看显示值

本诊断中，阶段 1–4 的返回值都是 `nil`，而且 Ruby 的 `nil` 是解释器单例，
所有 nil 的 `object_id` 都相同。因此“返回值相等”无法区分命中、生成还是未写回。
判断归属要看：

- 调用前两份 store 的键存在性；
- 实际生成器调用次数（内层是否为 0 代表命中）；
- 本阶段 `write` 事件落在哪一份 store、次数是多少；
- 异常后 `RequestStore.store` 是否恢复为外层对象（用 `equal?` 判断同一对象）。

阶段 5 使用唯一对象作为生成值，才适合用对象同一性验证“算出的对象被原样保存”。
