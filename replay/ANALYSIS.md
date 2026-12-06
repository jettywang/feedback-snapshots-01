# Rack::Session::Pool 并发可见性回放报告

环境：Ruby 4.0.7、rack 3.2.8、**rack-session 2.1.2**（源码即本仓库）。
回放脚本：

- `replay/replay_pool_race.rb`：当前版本四场景 + 一条互不相关会话对照。
- `replay/replay_pre_cve_behavior.rb`：临时去掉 2.1.1 引入的回写守卫，复现升级前行为。
- 输出存档：`replay/replay_output.txt`、`replay/replay_pre_cve_output.txt`。
- 复跑命令：`ruby -Ilib replay/replay_pool_race.rb`

## 1. 四个分支各自做了什么（决定可见结果）

Pool 用单一 `@mutex`（`lib/rack/session/pool.rb:33`）保护一个内存 `Hash`，
对外的 SID 是 `public_id`，池里实际键是 `private_id = "2::" + SHA256(public)`
（`lib/rack/session/abstract/id.rb:31`）。

- 读 / 建会话 `find_session`（`pool.rb:44`）：整段在锁内。带 SID 且命中就返回
  **同一个 Hash 引用**；未命中则生成新 SID 并存入空 Hash。`generate_sid` 在锁内查重，
  因此不会分配重复 SID。
- 加载语义 `SessionHash#load!`（`id.rb:194`）：把池里的 Hash 经 `stringify_keys`
  **浅拷贝成请求私有 `@data`**。请求期间改的是这份拷贝，池内原值不动，直到提交。
- 写 `write_session`（`pool.rb:54`）：锁内先做存在性守卫
  `return false unless get_session_with_fallback(...)`（`pool.rb:56`，2.1.1 为修
  CVE-2025-46336 新增），通过后用 `@pool.store` **整包替换**该 SID 的值，
  **不是字段级合并**。守卫失败时返回 false，中间件只往 `rack.errors` 打
  `Warning! ... failed to save session. Content dropped.`（`id.rb:397`），
  不抛异常、不设 Cookie。
- 续签 / 销毁 `delete_session`（`pool.rb:62`）：锁内同时删除 public 与 private 两个键。
  `renew`：删旧键后生成新 SID、存空 Hash 并返回新 SID；随后 `commit_session`
  （`id.rb:381`）把请求里的数据写回**新 SID**，并下发新 Cookie。
  `drop: true`：删完直接返回 nil，`commit_session` 提前 return（`id.rb:387`），
  不下发 Cookie。

关键不对称：锁只保证“单次池操作”原子，**不覆盖整条请求的加载→修改→提交**。
两条请求各拿一份快照拷贝，谁后提交谁整包覆盖；而 `renew/drop` 还会先把旧 SID 删除，
使旧 SID 上的晚到写命中守卫被丢弃。

## 2. 门闩回放结论（同一会话，两条请求都先加载再按序提交）

W=只更新偏好的请求（pref→v2），R=续签（pref→renewed），D=丢弃。
完整数据见 `replay/replay_output.txt`。

| 场景 | 提交顺序 | 响应公开 SID | 池中实际键 | 下一跳读到 | 警告 |
|---|---|---|---|---|---|
| 1 续签晚到 | W 后 R | W 无 Cookie；R 给**新 SID** | 只剩新 private 键，值 `renewed` | 旧 Cookie→空新会话；新 Cookie→`renewed` | 无 |
| 2 续签先到 | R 后 W | R 给新 SID；W 无 Cookie | 只剩新键 `renewed`，**v2 丢失** | 旧→空；新→`renewed` | **Content dropped** |
| 3 丢弃晚到 | W 后 D | 两者都无 Cookie | **池清空 size=0** | 旧 Cookie→空新会话 | 无 |
| 4 丢弃先到 | D 后 W | 两者都无 Cookie | 池保持空，**v2 未复活** | 旧→空 | **Content dropped** |
| 对照 | 两个互不相关 SID 并发 | 均无新 Cookie | 两个独立键，分别 `A-v2`/`B-v2` | A→`A-v2`，B→`B-v2` | 无 |

对应生产现象：偏好请求先改好、续签/丢弃后完成时，偏好随旧 SID 一起失效（场景 1/3）；
若续签先完成、旧请求晚到，其写在 `write_session` 守卫处被静默丢弃（场景 2/4），
这正是“只看到旧请求完成得晚、改动却没生效”的根因。两种顺序下偏好都不会出现在最终有效会话里。

## 3. 升级前后差异（CVE-2025-46336）

去掉 `pool.rb:56` 守卫后（`replay/replay_pre_cve_output.txt`）：

- 续签先到 + 写晚到：池 size 变为 **2**，旧 SID 被重新写入 `v2`，旧 Cookie 下一跳
  读到 `v2`——**已注销/已轮换的旧 SID 复活**（会话固定）。
- 丢弃先到 + 写晚到：池重新出现旧 SID（`v2`），drop 被完全抵消。

2.1.2 同样顺序下池保持单键/为空并打 Content dropped。升级改变的是“晚到写”的归宿：
从**静默复活旧 SID** 变为**静默丢弃**。安全姿态改善，但应用若依赖旧行为就会观察到写丢失。

## 4. 哪些由存储层锁保证，哪些必须应用自理

存储层（`@mutex`）已经保证、应用无需再加锁：

- 单次 `find/write/delete` 的原子性，池 Hash 不会被并发破坏。
- SID 唯一性（锁内查重）。
- 已删除 SID 不会被晚到写复活（2.1.1+ 守卫），renew/drop 的删键与新建在同一临界区。
- 不同 SID 之间天然隔离（对照场景），不存在跨会话串数据。

存储层**不**保证、必须应用处理：

- 请求级读-改-写的可串行化/字段级合并。提交是整包替换，两个同 SID 写并发时
  后提交者覆盖前者，无版本号、无冲突检测（顶部注释自称 “merging manner”，实际并非合并）。
- 续签/丢弃与在途请求的协调。旧 SID 上的晚到写会被静默丢弃，仅在 `rack.errors` 留告警。
- 浅拷贝的嵌套对象仍按引用共享（`stringify_keys` 只浅拷顶层），多线程直接改嵌套值无防护。
- 多进程/多机：内存池每进程独立，锁不跨进程；横向扩容需换共享后端，不能依赖此池。

应用侧建议：对同 SID 的关键读-改-写加**按 SID 分段的应用锁**（或乐观版本号 CAS）；
续签（登录/提权）放在入口串行点，并让持有旧 SID 的在途请求**重试或显式失败**，不要静默；
监控 `rack.errors` 中的 `failed to save session. Content dropped.`；对嵌套值整体替换而非原地改。

## 5. 可执行的部署判定标准（go / no-go）

在预发用同一脚本回放，全部满足才允许 go：

1. 版本门槛：`Rack::Session::VERSION >= 2.1.1`，且 `write_session` 含
   `return false unless get_session_with_fallback(...)` 守卫。
2. 防复活：续签先到/丢弃先到两场景（场景 2、4）跑后，旧 SID 的 `private_id` **不得**
   出现在 `pool.pool` 中；断言 `pool.pool.key?(Rack::Session::SessionId.new(old).private_id) == false`。
3. 丢弃语义：两个 drop 场景后 `pool.pool.size` 与基线一致（同会话 drop 后为 0），
   响应 `Set-Cookie` 为 nil。
4. 告警可见：场景 2、4 必须各产生 1 条 `Content dropped` 警告，并确认生产日志/监控能采集到该字符串。
5. 隔离：互不相关会话对照中，A、B 下一跳分别读到 `A-v2`、`B-v2`，且池始终为 2 个独立键。
6. 应用一致性：在加入按 SID 应用锁/版本 CAS 后重放场景 1–4，关键业务字段零丢失
   （断言最终有效会话包含期望偏好，或在途请求收到明确的可重试错误，而非静默成功）。
7. 部署形态：若为多进程/多机，确认未使用内存 `Pool` 承载跨进程会话；仍用内存池则 no-go。

任一条不满足即 no-go：第 2/3 条不达标意味着回退到了有会话固定风险的旧行为；
第 4/6 条不达标意味着晚到写会无声丢失且无运营感知。
