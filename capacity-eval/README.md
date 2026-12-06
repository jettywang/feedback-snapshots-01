# 容量与迁移评估 harness（Rack Cookie 会话 → 服务端）

本目录是一份**可实跑**的容量/迁移评估，直接使用仓库工作区里的 `rack-session`
（`../lib`，v2.1.2，含 CVE-2026-39324 修复）与 `.feedback` 锁定的 Rack 3.2.9。
评估结论与实测数字见 [`REPORT.md`](./REPORT.md)；机器可读结果在
[`results/assessment.json`](./results/assessment.json)，完整输出在
[`results/transcript.txt`](./results/transcript.txt)。

## 一键运行

在仓库根目录执行：

```sh
capacity-eval/run.sh
# 等价于：
# .feedback/bundle-env exec ruby capacity-eval/run_eval.rb
```

脚本会：

1. 二分调参，找到平面 ASCII 组贴近 `4096 - key.size = 4084` 硬闸的最大界面长度 `u_A`；
2. 用**相同 UI 字符数**构造两组值（A 平面 ASCII / B 深嵌套 CJK）；
3. 逐层计量 `UI 字符 → Marshal/JSON → 旧 Base64/HMAC → V1/V2 加密封装 → 实际 Set-Cookie 头行 → 回传 Cookie 头`；
4. 用真实 `Rack::Session::Cookie` 中间件 + 自写 Cookie 罐跑端到端：A 近限成功、B 同长度容量失败、
   旧 HMAC Cookie 读入再续签链、旧 Cookie 超闸续签失败与切流、`Rack::Session::Pool` 服务端对照；
5. 计算每个字段的边际字节与可整体移出的字段组合，并对推荐组合做真实栈复验；
6. 全部关键不变量以断言校验，失败时退出码为 1；结果写入 `results/assessment.json`。

所有尺寸数字确定性可复现（加密随机量只改变 salt/IV/填充内容，不改变长度）。

## 文件

- `pref_datasets.rb` — 两组等 UI 长度、不同字节分布/嵌套的数据构造器；密钥与 4084 闸常量。
- `local_app.rb` — 本地偏好 app（`/prefs/set`、`/prefs/get`、`/health`，附带 `csrf_token` 兄弟 Cookie）
  与 `MeasuringCookie`（记录每次 `write_session` 的真实编码长度/闸判定，不改变行为）。
- `jar.rb` — 模拟浏览器的最小 Cookie 罐：从 `Set-Cookie` 取线上原始值、回拼 `Cookie` 头。
- `run_eval.rb` — 评估主程序（分层计量、调参、场景、迁移、Pool、组合、判定层、JSON 输出、断言）。
- `serve.rb` — 可选的真实 TCP socket 小服务器（仅标准库 + Rack），用于 `curl -i`/浏览器手工核对原始响应头：

  ```sh
  .feedback/bundle-env exec ruby capacity-eval/serve.rb            # http://127.0.0.1:9292/
  curl -i -c /tmp/jar.txt 'http://127.0.0.1:9292/prefs/set?group=a&u=2156'
  curl -i -b /tmp/jar.txt 'http://127.0.0.1:9292/prefs/get'
  curl -i 'http://127.0.0.1:9292/prefs/set?group=b&u=2156'        # 容量失败
  ```

  注：本评估沙箱禁止 `bind(2)`（TCPServer 报 EPERM），所以自动化证据走
  `Rack::MockRequest`——它调用的是与任何 Rack handler 完全相同的中间件与
  `Rack::Utils.set_cookie_header` 头生成代码；`serve.rb` 在你本机放开端口绑定后可直接跑。

## 说明

- 评估不修改 `../lib` 下任何 gem 源码，全部新增文件都在本目录。
- 密钥为本地固定假密钥（新密钥 64B、旧 HMAC 密钥 32B），仅用于复现，勿用于生产。
- `Pool` 是进程内存储，只用于证明“Cookie 只剩 sid”的容量结论；生产应换 Redis/DB 等共享存储。
