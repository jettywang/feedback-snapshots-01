# 高体积普通偏好：Rack Cookie 会话 → 服务端 容量与迁移评估

> 可实跑证据：`capacity-eval/run.sh`（退出码 0，全部断言通过）；结构化结果
> `capacity-eval/results/assessment.json`；完整终端转录
> `capacity-eval/results/transcript.txt`。本报告所有数字均来自本次本地实跑
> （Ruby 4.0.7 / Rack 3.2.9 / 工作区 `rack-session` 2.1.2，含 CVE-2026-39324 修复），
> 固定密钥、确定性长度，重复运行尺寸不变。

## 结论速览

- **上线判定看 L3——真实下发的 `Set-Cookie` 会话头行（线上转义后的 name+value 与全部属性），并用 L2 中间件硬闸 + L4 回传 `Cookie` 头做端到端断言**；UI 字符数（L0）和 Marshal/JSON 字节（L1）只能做容量估算，不能作为交付判据。
- 本仓库 `Rack::Session::Cookie` 的硬闸在 **L2 编码值**：`encoded.bytesize > 4096 - key.bytesize`（默认 key `rack.session` = 12B → **4084B**）时 `write_session` 返回 `nil`，响应 **200 但不发会话 Cookie**，并向 `rack.errors` 写两条警告——失败对用户和业务响应体完全静默。
- 两组**界面长度完全相同（各 2156 个字符）**的偏好：A 平面 ASCII 在真实栈上 L2=**4052B**（距硬闸仅 32B）成功回读；B 深嵌套 CJK 的 L2=**11604B**（超闸 7520B），Cookie 被丢弃、下一次取到空会话。B 在自己的临界点只需 **199 个 UI 字符**就达到同样的 4052B Cookie——同样的“单字段字符上限”对两组会同时放行，交付结果却相反。
- 旧格式（legacy HMAC-SHA1 + Base64::Marshal）读入再用新 V2 加密续签，实测同载荷令牌从 **3954B → 4008B**（+54），完整头行 4041B，下一次取值一致；但存在精确的迁移危险窗口：构造载荷旧令牌 **4030B（贴闸）**、续签 **4092B（超闸 8B）**，续签被抑制，靠旧 Cookie 回读“带病工作”；一旦移除 legacy 配置，旧 Cookie 即不可读，写请求会签发匿名新会话覆盖旧数据。
- 服务端存储（`Rack::Session::Pool` 实测）把会话 Cookie 压到 **64B sid / 95B 头行 / 下次 Cookie 头 122B**，两份超大载荷均原样回读。
- 数据驱动的整体外移组合：B 类重结构偏好把 `draft_body + recent_doc_ids + search_history + workspace_layout` 四个字段整体移到服务端后，真实 Cookie L2=**1364B**、头行 **1399B**、回读一致；只移任意一个重字段仍超 4084 闸。

## 1. 实验设置与复现

- 被测代码：仓库工作区 `lib/rack/session/**`（`require_relative` 直接加载，不是系统 gem）；依赖用 `.feedback/Gemfile` 锁定的 vendor bundle（Rack 3.2.9、rack-test、minitest 等）。
- 运行方式：仓库根目录 `capacity-eval/run.sh`，或 `.feedback/bundle-env exec ruby capacity-eval/run_eval.rb`。
- 本地 app（`capacity-eval/local_app.rb`）：
  - `GET /prefs/set?group=a|b&u=<UI字符目标>[&drop=f1,f2]`：构造等长数据集写入 `rack.session['prefs']`，并由 app 经 `Rack::Response#set_cookie` 额外下发一个稳定的 `csrf_token` 兄弟 Cookie（61B 头行）。
  - `GET /prefs/get`：返回当前会话偏好与 SHA-256 校验和。
  - 用 `MeasuringCookie < Rack::Session::Cookie` 包裹，记录每次 `write_session` 收到的真实会话哈希、编码长度与闸判定（透传 `super` 返回值，不改变生产行为）。
- HTTP 证据：自动化用 `Rack::MockRequest` 走完整中间件栈，拿到的 `Set-Cookie` 是 `Rack::Utils.set_cookie_header` 生成的**真实头字符串**；Cookie 罐（`capacity-eval/jar.rb`）按浏览器方式保存线上原始值并在下一请求回拼 `Cookie` 头，Rack 解析时做 www-form 反转义。
- 沙箱禁止 `bind(2)`（实测 `TCPServer` 报 EPERM），故未起端口；`capacity-eval/serve.rb` 提供仅用标准库的真实 socket 服务器，已验证其原始响应渲染路径（不绑定也可调用 `CapacityServe.handle_raw_request`），你在本机放开端口后可用 `curl -i -c/-b jar` 复核。
- 固定密钥：新加密密钥 64B（`'0123456789abcdef'*4`，满足 V1/V2），旧 HMAC 密钥 32B。仅本地评估。

## 2. 两组数据：界面等长，字节分布与嵌套不同

两组的 5 个偏好字段在**每个顶层字段上的 UI 字符预算完全相同**（由同一套百分比权重分配），合计均为 2156 字符（含 `theme/ui_locale/client` 等 22 个元数据字符）：

| 顶层偏好字段 | UI 字符（A=B） | A：UTF-8 字节（平面 ASCII） | B：UTF-8 字节（深嵌套 CJK） | B 的结构 |
|---|---:|---:|---:|---|
| `draft_body` | 769 | 769 | 2307 | 单个 CJK 长字符串（3B/字） |
| `recent_doc_ids` | 513 | 513 | 1281 | 6 个文档对象：`id`(ASCII)+`title`+`labels[2]` |
| `search_history` | 384 | 384 | 1152 | 6 个查询对象：`query`+`filters{scope,hint}` |
| `workspace_layout` | 298 | 298 | 894 | 2 看板×3 列×4 卡片，含 title/tags/assignee{name,team} 共 128 个叶子 |
| `notification_rules` | 170 | 170 | 510 | 4 个 channel{channel,template}+`digest_text` |
| 元数据标量 | 22 | 22 | 22 | `schema_version/theme/ui_locale/client` |
| **合计** | **2156** | **2156** | **6166** | — |

A 组结构浅（字符串、字符串数组、浅哈希），内容全 ASCII；B 组字符全为中文（UTF-8 每字 3 字节）且嵌套 5–6 层、键名在每个节点重复。构造器把每个字符串叶子生成为**精确字符数**，所以 UI 长度严格相等、尺寸完全可复现。

## 3. 分层容量实测：编码 → 封装 → 响应头

对同一把密钥、默认 Cookie 选项（`path=/; HttpOnly`，无 SameSite/Secure）逐层计量（字节；“字符”行除外）：

| 层 | 产物 | A 平面 ASCII | B 嵌套 CJK |
|---|---|---:|---:|
| L0 | 界面长度（`each_char` 字符数） | 2156 字符 | 2156 字符 |
| L0 | 字符串叶子 UTF-8 字节 | 2156 | 6166 |
| L1 | `Marshal.dump(偏好对象)` | 2831 | 8465 |
| L1 | `JSON.generate(偏好对象)` | 2557 | 8635 |
| L1 | `Marshal.dump(完整会话哈希, 字符串 sid)` | 2933 | 8567 |
| L1 | `JSON.generate(完整会话哈希, 字符串 sid)` | 2647 | 8725 |
| L2 | 旧无签名 `Base64::Marshal` Cookie 值 | 3912 | 11424 |
| L2 | 旧 HMAC-SHA1 签名令牌 `b64--hex` | 3954 | 11466 |
| L2 | **新 Encryptor V2 / Marshal / pad32（生产默认）** | **4008** | **11516** |
| L2 | 新 V2 / JSON / pad32（`serialize_json: true`） | 3624 | 11732 |
| L2 | 新 V2 / Marshal / 关闭填充 `pad_size: nil` | 3996 | 11508 |
| L2 | 新 V1（AES-256-CTR+HMAC）/ Marshal / pad32 | 4036 | 11544 |
| L3 | 默认属性 `Set-Cookie` 头行（Rack 转义后） | 4041 | 11547 |
| 实测 | 真实新鲜请求 `write_session` 收到的会话哈希 Marshal | 2973 | — |

读数：

- **最大的膨胀来自 base64（×4/3）而非加密**：L1 会话约 2.9KB → L2 base64 类产物约 3.9–4.0KB。加密封装本身只增加约 60–120B：V2 帧 = 1B 版本 + 32B salt + 12B IV + 16B GCM tag，外加 pad32 的 2B 长度前缀与 2–32B 随机填充（明文被补齐到 32 的倍数）。
- **Rack 头生成会再转义**：`Rack::Utils.set_cookie_header` 对值做 `URI.encode_www_form_component`，urlsafe-base64 末尾的 `=` 填充变成 `%3D`（每个 +2B）；cookie 解析时 `decode_www_form_component` 还原（这正是 V2 改用 urlsafe base64、避免 `+` 被解码成空格的原因）。
- **属性与 name 是固定开销**：`rack.session=` 13B，`; path=/; httponly` 18B；若再加 `SameSite=Lax`（约 +14B）或 `Secure`（+8B）或更长的 cookie 名，近限 Cookie 会进一步贴线/越线。
- **JSON vs Marshal 没有 universal 赢家**：A 这种扁平 ASCII 数据，JSON 会话比 Marshal 小（2647 vs 2933；V2 令牌 3624 vs 4008，约 −9.6%），因为 Marshal 有逐对象/ivar 开销且真实会话里的 `SessionId` 委托对象更占字节；B 这种深嵌套、重复键多的数据，JSON 反而略大（8725 vs 8567；11732 vs 11516），因为键名和引号在每个节点重复。`serialize_json: true` 是安全增强，但不是容量银弹；本版本加密管线**不做压缩**（`cookie.rb` 文档里的 `:gzip_over` 无实现；压缩只存在于未加密的 `Base64::ZipJSON` coder）。对高度重复的偏好数据，压缩收益会很大，但根治方向仍是服务端存储。
- 真实新鲜请求的 L2（A=4052）比“字符串 sid 理想哈希”的预测值（4008）大约 44B，来自会话哈希里真实的 `Rack::Session::SessionId` 对象的 Marshal 形态与填充取整。**所以容量判定必须用真实请求的头，不能只靠离线编码器估算。**

## 4. 端到端：一次近限成功，一次等长容量失败

### 4.1 A 组（u=2156）——贴近限制的成功

二分查找得到 A 最大可交付 UI 长度 `u_A=2156`（2156 过、2220 拒）。真实栈首请求 `GET /prefs/set?group=a&u=2156`：

- 响应 `200`，响应头含两条 `Set-Cookie`（app 的兄弟 Cookie 在前，会话 Cookie 在后）：
  - `csrf_token=c261…d7eb; path=/; httponly` — **61B**
  - `rack.session=AtPAKtSp…`（V2/Marshal/pad32，urlsafe base64）— 头行 **4087B**
- 从真实头反解：线上转义值 4056B → `Rack::Utils.unescape` 后的 **L2 真实值 4052B**，对硬闸 4084 仅余 **32B**；`key(12)+'='(1)+线上值(4056)` = **4069B**；完整头行 4087B；整个响应头块（含 Content-Type/Content-Length）渲染为 **4263B**。
- 用响应里的 Cookie 罐回放下一次 `GET /prefs/get`：`Cookie` 头（csrf+会话）共 **4114B**（仅会话 `name=value` 为 4069B），状态 200，返回偏好的 SHA-256 与写入完全一致；用 `stack.encryptors.first.decrypt` 解出的 `prefs` 与构造对象深相等。
- 第二次响应因每次随机 salt/IV/填充**重新续签**，会话值轮换但头行仍是 4087B、回读仍一致。加密 Cookie 每次响应值都变，意味着 `set_cookie` 的“值未变就不下发”优化对加密会话不生效（ authenticated 响应通常不应被缓存，符合预期）。

### 4.2 B 组（同样 u=2156）——容量失败

`GET /prefs/set?group=b&u=2156`（UI 长度与 A 严格相同）：

- 业务响应仍是 **200**，body 里 `ok:true` 且带数据集校验和——app 以为已写入；
- 响应**只有 csrf 一条 Set-Cookie（61B），没有 `rack.session`**；
- `MeasuringCookie` 记录 L2=**11604B**，超 4084 闸 **7520B**；
- `rack.errors` 捕获两条警告（生产中第二条类名是 `Rack::Session::Cookie`，这里是测量子类名）：
  - `Warning! Rack::Session::Cookie data size exceeds 4K.`
  - `Warning! CapacityEval::MeasuringCookie failed to save session. Content dropped.`
- 浏览器罐里只有 csrf；下一次 `GET /prefs/get` 用 `Cookie: csrf_token=…` 请求，返回 `has_prefs:false`——**用户看到保存成功，偏好却没有交付到下一次请求**。

### 4.3 边界扫描（最后成功 / 首次失败）

| 组 | UI 字符 u | 实测 L2 (B) | 闸判定 | Set-Cookie 行 (B) |
|---|---:|---:|---|---:|
| A | 1900 | 3708 | 过 | 3739 |
| A | 2028 | 3880 | 过 | 3913 |
| A | **2156** | **4052** | **过（最大）** | **4087** |
| A | 2220 | 4136 | 拒 | 无 |
| A | 2284 | 4220 | 拒 | 无 |
| B | 167 | 3964 | 过 | 3995 |
| B | **199** | **4052** | **过（自身最大）** | **4087** |
| B | 231 | 4180 | 拒 | 无 |
| B | 263 | 4308 | 拒 | 无 |

同样卡在 L2≈4052 的近限点，A 需要 2156 个 UI 字符，B 只需 **199 个**（密度差约 10.8 倍）。L2 随长度呈阶梯跳变（pad32 补齐 + base64 4 字节对齐），所以“留一点余量”要用真实尺寸验证，不能线性外推。

## 5. 上线判定应以哪一层为准

**主判据是 L3：在真实 app + 真实中间件上发出请求后，实际 `Set-Cookie` 中会话 Cookie 的线上形态字节数**——即 `Rack::Utils.set_cookie_header` 产出的 `key=<Rack 转义后的 L2>` 加上全部已配置属性。原因：浏览器约 4KB/Cookie（RFC 6265 建议 UA 至少支持 4096 字节/Cookie，按 name+value 计量；Chrome/Firefox/Safari 量级相近，超限行为为拒绝或截断）、反向代理/应用服务器的头缓冲（如 nginx `large_client_header_buffers` 默认 `4 8k`）都作用在头/ Cookie 层；L0 字符数与 L1 序列化字节和线上尺寸之间隔着 UTF-8 宽度、Marshal/JSON 结构开销、base64、加密帧与填充、percent-escape、属性与兄弟 Cookie，没有固定换算。

但 L2 是本库**内置、会直接导致静默丢会话的硬闸**，必须同时满足；L4（下一次请求的 `Cookie` 头总字节）用于覆盖多 Cookie 合计与请求侧缓冲。建议把上线门禁做成 runner 里那样的端到端断言，而不是单字段校验：

| 判定层 | 阈值/预算 | 本次 A 实测 | 本次 B 实测 | 不满足的后果 |
|---|---|---:|---:|---|
| L2 编码值（gem 硬闸） | `≤ 4096 - key.bytesize = 4084` | 4052（余 32） | 11604（超 7520） | 不发会话 Cookie、内容丢弃、两条警告 |
| L3 线上 name+转义值 | `≤ 4096`；内部目标 `≤ 3900` | 4069 | —（无 Cookie） | 浏览器/代理可能拒绝或截断 |
| L3 完整 Set-Cookie 行（含属性） | 保守 `≤ 4096`，并按实际 SameSite/Secure/key 复算 | 4087（加 `SameSite=Lax` 约 4101） | — | 更严格中间件/头缓冲风险 |
| L4 下次 `Cookie` 头合计 | `< 8192`（常见代理请求头缓冲），并监控 | 4114（含 csrf） | 仅 csrf 61B 级 | 超大请求头被 400/414 拒绝 |

**推荐内部预算：L2 ≤ 3800B**（此时 A 类形态完整头行约 3.84KB，即便加 SameSite/Secure 或换更长 cookie 名仍在 4096 内），硬闸 4084 作为最后防线；任何新偏好字段/新加密选项/新 Cookie 属性上线前，必须在 CI 跑这个真实栈尺寸断言 + Cookie 罐回读一致性断言。

## 6. 保留旧 Cookie 回读的预算与实测

### 6.1 本版本支持的旧格式

`Rack::Session::Cookie` 的回读顺序（`lib/rack/session/cookie.rb:213`）：

1. 先用 `secrets:` 构造的 Encryptor 数组逐个尝试新格式（默认 `:guess_version` 可解 V1/V2，续签始终用第一个 encryptor 的 V2）；
2. 全部失败且配置了 `legacy_hmac_secret`（或旧的 `:secret`）时，按 `data--digest` 做 HMAC 校验，再用 `legacy_hmac_coder`（默认 `Base64::Marshal`）解码——即测试夹具里的
   `Base64::Marshal.encode(session) + "--" + HMAC-SHA1(secret, b64)`；
3. 仅当**没有任何 encryptor** 时才回退到裸 `:coder`（CVE-2026-39324 修复：配置了 encryptor 但解密失败时不再回退未加密 coder，伪造的裸 Base64::Marshal Cookie 会被拒绝）。

因此“保留旧 Cookie 回读”的正确做法是迁移期同时配置 `secrets: [当前新密钥]` 与 `legacy_hmac_secret: 旧签名密钥`（摘要算法/coder 按老部署实际值指定）；**早在无 secret 时代下发的裸 Base64::Marshal Cookie，在加了 `secrets:` 后无法回读**，需要让这部分用户重新建立偏好/登录。

### 6.2 成功续签链（`migration_ok`，载荷 = A@2156）

用旧格式为 A 组载荷签发 legacy Cookie（固定旧 sid，64 字符），请求配置了新+旧两套密钥的迁移栈 `GET /prefs/get`：

- 旧令牌真实尺寸 **3954B**（与第 3 节离线分层完全一致）；经 Rack 转义后的线上值 3956B；带默认属性的旧式头行估算 3987B。
- 首请求先尝试新 Encryptor 解旧令牌，失败并记录 `Session cookie encryptor error: invalid message`；随后 legacy HMAC 校验通过、`Base64::Marshal` 解出原会话，app 读到的 SHA 与源载荷一致。
- 提交时用新 V2/Marshal/pad32 **重新续签**：从真实响应头反解的新 L2=**4008B**（与“纯字符串 sid 会话”的离线预测逐字节等长），完整新头行 **4041B**，name+线上值 4023B；响应同时下发 61B 的 csrf。
- 用新 Cookie 罐第二次 `GET /prefs/get`：回传 `Cookie` 头 **4068B**，取到的值 SHA 一致；响应再次轮换续签（头行仍 4041B）。

结论：对这个近限但可过闸的载荷，旧→新迁移链路完整，且**续签后尺寸只增加约 54B**，仍在预算内。

### 6.3 危险窗口：旧 Cookie 贴闸、续签超闸（`migration_over`）

runner 对专用迁移载荷做尺度搜索，找到精确窗口 `scale=42`：旧 HMAC 令牌 **4030B**（≤4084，仅余 54B，是旧部署当年能成功下发的尺寸），同一哈希走新 V2 续签为 **4092B**（**超闸 8B**）。真实链路验证：

- 旧 Cookie 请求：legacy 读回 SHA 一致；`rack.errors` 依次出现 encryptor 探测错误、`data size exceeds 4K`、`failed to save session`；响应**没有新的 `rack.session` Set-Cookie**，只有 csrf。
- 浏览器因没有收到替换 Cookie，仍持有旧令牌；第二次带旧 Cookie 请求**仍能经 legacy 路径读到全部偏好**（`legacy_retry_still_readable=true`）。这会让迁移“看起来正常”，但新格式续签每次都失败、尺寸问题被旧路径掩盖。
- 切流（移除 `legacy_hmac_secret`，只留 `secrets:`）后用同一旧 Cookie：新 Encryptor 失败且无 legacy/coder 回退；`Cookie#extract_session_id` 从**解码后**的 `session_id` 取 id，解码失败得到 `nil`，会话被视为不存在；只读的 `/prefs/get` 不触发写提交，响应只回 csrf、不下发新会话 Cookie，偏好为空。
- 随后带同一陈旧 Cookie 发一个写请求 `/prefs/set?group=a&u=512`：中间件无条件加载并创建匿名新会话，签发 **1993B** 的新会话头行；下一次用新罐读取，得到的是新的小数据集（SHA 与本次写入一致、与旧迁移载荷不同）——旧偏好被新会话覆盖，迁移期未外移的重字段在此刻丢失。

### 6.4 迁移预算与操作清单

- **按“续签后尺寸”做预算，而不是旧 Cookie 尺寸**：同一载荷新封装相对 legacy 签名令牌实测净增约 **+50～90B**（V2 帧/填充/base64 与 legacy 40 字符 HMAC 后缀相抵后的净值），再加 Rack 转义（`=`→`%3D`，最多 +4B）与属性（约 +18B，加 SameSite/Secure 更多）。建议把旧 Cookie 的最大实测尺寸 × 该增量后，仍满足第 5 节的 L2≤3800 内部目标。
- **重叠期成本**：每个携带旧 Cookie 的请求都会先产生一次新 Encryptor 解密失败并写 `rack.errors`（生产会进日志/错误监控，建议按 `Session cookie encryptor error` 做降噪或计数）；legacy 路径仍需保留旧密钥与可能的旧摘要/coder 配置。
- **轮换顺序**：`secrets: [当前主密钥, …]`——加密永远用第一个 encryptor，解密按数组顺序尝试；`legacy_hmac_secret` 用旧签名密钥。
- **保留时长**：保留 legacy 回读直到旧 Cookie 自然老化（持久 Cookie 看 `expire_after/max_age`，会话级 Cookie 看浏览器生命周期），用 legacy 读计数确认归零并跨过一个完整 Cookie 周期后再删配置；删除前必须先完成重字段外移（第 7 节），让所有续签 Cookie 都是小尺寸。
- **迁移期防护**：在 CI/预发用真实栈跑第 5 节的尺寸+回读断言；对 `rack.errors` 中 `data size exceeds 4K` / `failed to save session` 建告警——出现即说明有用户的偏好正在被静默丢弃。

## 7. 服务端移出对照与可整体移出的字段组合

### 7.1 `Rack::Session::Pool` 对照（同两份数据）

把同一 app 挂到 `Rack::Session::Pool`（服务端进程内存储），其余选项不变：

| 数据 | 会话 Cookie 值 | 会话头行 | 下次 Cookie 头（含 csrf） | 回读一致 | 服务端池 Marshal  footprint |
|---|---:|---:|---:|---|---:|
| A @2156 | 64B（64-hex sid） | 95B | 122B | 是 | ~2921B |
| B @2156 | 64B（64-hex sid） | 95B | 122B | 是 | ~8555B |

Cookie 层与偏好体积彻底解耦；Pool 的 `write_session` 没有 4K 闸。注意 Pool 是单进程内存、多 worker/多机不共享且重启丢失，生产应换成 Redis/数据库等共享存储（同样以 sid 为键、带 TTL），本评估只证明容量结构。

### 7.2 B 组各字段的 Cookie 层边际（生产 V2/Marshal/pad32）

| 字段 | UI 字符 | UTF-8 B | 单独 Marshal B | 移除后 L2 边际下降 (B) |
|---|---:|---:|---:|---:|
| `draft_body` | 769 | 2307 | 2319 | 3112 |
| `workspace_layout` | 298 | 894 | 2340 | 3156 |
| `recent_doc_ids` | 513 | 1281 | 1542 | 2048 |
| `search_history` | 384 | 1152 | 1396 | 1876 |
| `notification_rules` | 170 | 510 | 662 | 896 |

L2 边际受 pad32/base64 取整影响会阶梯化（小字段可能显示 0 或 40），判断字段成本应同时看单独序列化字节与组合后的真实 L2。`workspace_layout` 只有 298 个 UI 字符却因深层重复键成为最大 Marshal 成本项（2340B），是“嵌套结构税”的典型。A 组对应边际（同口径）：`draft_body` dL2≈1068（单独 Marshal 781B）、`recent_doc_ids` ≈812、`workspace_layout` ≈640、`search_history` ≈596、`notification_rules` ≈468。

### 7.3 可整体移出的字段组合（按实测）

B 组组合评估（把所列字段从 Cookie 会话移到服务端存储后，Cookie 仅保留其余字段）：

| 移出组合 | 剩余 L2 (B) | 完整头行 (B) | name+线上值 (B) | 判定 |
|---|---:|---:|---:|---|
| 不移出（全保留） | 11516 | 11547 | 11529 | 超闸 7520 |
| 仅 `draft_body` | 8404 | 8439 | 8421 | 仍超闸 |
| 仅 `workspace_layout` | 8360 | 8393 | 8375 | 仍超闸 |
| `draft_body + search_history` | 6524 | 6555 | 6537 | 仍超闸 |
| `recent_doc_ids + search_history + draft_body` | 4476 | 4507 | 4489 | 仍超 4084 |
| `workspace_layout + draft_body` | 5288 | 5321 | 5303 | 仍超闸 |
| **`recent_doc_ids + search_history + draft_body + workspace_layout`** | **1320** | **1353** | **1335** | **安全（≤3800 目标）** |
| 上述四个 + `notification_rules`（只剩标量） | 380 | 411 | 393 | 极简 |

对推荐的四字段组合，runner 又通过真实 Cookie 栈 + `&drop=...` 复验：**真实 L2=1364B、头行=1399B、name+线上值=1381B、下次 Cookie 头=1426B、回读 SHA 一致**（比离线预测多约 44B 正是真实 `SessionId` 对象开销，与第 3 节结论一致）。

A 类（扁平 ASCII）近限负载的组合更轻：仅移出 `draft_body`，离线 L2 即从 4008 降到 **2940**（真实栈预计约 2984），达到 ≤3800 目标；移出 `draft_body + workspace_layout` 到 2300；四件全移到 892。

**建议的整体移出清单（按优先级）：**

1. **第一批（所有接近 4K 的 Cookie 都应外移）**：`draft_body`（长文本草稿）、`workspace_layout`（看板/列/卡片深嵌套布局）、`recent_doc_ids`（最近文档列表）、`search_history`（搜索历史）——这四个是 B 类失败的全部主因，组合移出后 Cookie 降到 ~1.4KB。
2. **第二批（随用户使用增长、建议同批外移）**：`notification_rules` 的渠道模板/明细（保留少量开关标量在 Cookie）。
3. **可留在 Cookie 的小偏好**：`theme`、`ui_locale`、`density`、`reduced_motion`、`schema_version` 等标量与小枚举（合计几十字节）。
4. 服务端记录以会话 sid（或登录后的 user id）为键存这些字段，带 TTL；Cookie 只留 sid + 少量标量；迁移期可在读取旧 Cookie 时把重字段“懒搬运”到服务端，再让续签 Cookie 瘦身为小尺寸，从而避开第 6.3 的续签超闸窗口。

## 8. 为什么仅限制单字段长度不能保证交付

1. **字符上限管不到字节**：两组每个顶层字段的 UI 字符数完全相同（769/513/384/298/170），但 B 组 UTF-8 叶子字节是 A 的 2.86 倍（6166 vs 2156）；中文 3 字节/字，emoji/四字节字符更甚。按“每字段 ≤ N 字符”的策略两组都会通过。
2. **嵌套结构有独立于文本长度的开销**：`workspace_layout` 在 B 中仅 298 字符却产生 2340B Marshal（约 7.9B/字符，重复键名、对象/ivar、数组封装），A 的同名字段 298 字符只占 470B（约 1.6B/字符）。限制叶子字符串长度不限制层数、节点数和重复键。
3. **尺寸在多层被放大且取整**：序列化 → base64 ×4/3 → 加密帧 + pad32 补齐（最多 32B 明文）→ Rack 转义 `=` → name 与属性。扫描显示 B 的 L2 每增加约 32–64 个 UI 字符就跳一档（4052→4180→4308），单字段阈值无法预测总 cookie 落在哪一档。
4. **预算对象是整条 Cookie，不是单个字段**：N 个字段各自合规，合计仍可越界；再加上 `csrf_token` 等兄弟 Cookie 与 `Path/HttpOnly/SameSite` 属性，L3/L4 比任何单字段度量都大。
5. **真正执行交付的限制在 L2/L3，且失败是静默的**：本 gem 在 L2 超闸时不发 Set-Cookie、app 仍返回 200 与成功体，只写 `rack.errors`；B 组实验中用户“保存成功”，下一次请求却是空会话。单字段校验既不在这一层、也不做端到端回读，因此不能保证交付。
6. **迁移会改变同一数据的层尺寸**：旧 HMAC 令牌能过的载荷，续签加密 Cookie 可能超闸（第 6.3 的 4030→4092）；按旧格式/旧字段上限做的容量结论在新管线上不成立。

## 9. 落地建议（按序）

1. 用本 harness 把**真实生产样本**（按 P95/P99 偏好体积、真实字段名、真实 Cookie 属性与密钥长度）替换 `pref_datasets.rb` 的合成数据，跑 `run_eval.rb`，把 `go_live_criterion` 的断言接入 CI/预发。
2. 先外移第 7.3 节第一批四组字段到共享服务端存储（Redis/DB，sid/user 键 + TTL），Cookie 只留标量与 sid；`Rack::Session::Pool` 仅作本地/单进程验证。
3. 迁移期保留 `legacy_hmac_secret` 回读（旧 HMAC 格式），新密钥放 `secrets:` 首位；对旧会话做“读旧 Cookie → 搬运重字段到服务端 → 续签瘦 Cookie”的懒迁移；按 legacy 读计数与 `rack.errors` 告警决定下线 legacy 配置的时间。
4. 上线门禁：真实栈断言会话 `Set-Cookie` 存在、L2 ≤ 3800（目标）/4084（硬闸）、线上 name+value ≤ 4096、完整头行按实际属性复核、Cookie 罐回读 SHA 一致、回传 Cookie 头 < 8192。
5. 监控 `data size exceeds 4K`、`failed to save session`、`Session cookie encryptor error` 三类日志；对加密 Cookie 每次响应轮换值导致的 `Set-Cookie` 与缓存行为做确认。

## 10. 产物与边界

- 代码：`capacity-eval/pref_datasets.rb`（数据/常量）、`capacity-eval/local_app.rb`（app + 测量中间件）、`capacity-eval/jar.rb`（Cookie 罐）、`capacity-eval/run_eval.rb`（评估/断言/JSON）、`capacity-eval/serve.rb`（可选真实 socket 服务器）、`capacity-eval/run.sh`。
- 结果：`capacity-eval/results/assessment.json`（全部结构化数字）、`capacity-eval/results/transcript.txt`（本次终端转录）。
- 边界：自动化在 `Rack::MockRequest` 内完成（与真实 handler 共用中间件和头生成代码）；本沙箱禁止本地端口绑定，故未跑真实 TCP；浏览器实际 4KB 执行细节与生产代理/服务器缓冲需在目标环境用 `serve.rb` + `curl -i`/浏览器再复核一次。合成数据用于揭示机制与量级，生产门禁请用真实分布数据重跑。
