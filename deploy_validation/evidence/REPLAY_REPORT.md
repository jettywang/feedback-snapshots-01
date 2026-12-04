# XML-RPC 加固补丁接口 — 隔离进程回放报告

- 生成时间(UTC): 2026-12-04T16:31:07Z
- Python: 3.12.11 (`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58428/workspace/.venv/bin/python`)
- 真实回调目标: `echo('xmlrpc-58428-short-ok')` 与 `add(a,b)`（本矩阵统一回放 echo 短响应）
- 服务端传输后端: socketpair
- 说明: 本会话沙箱禁止 bind/listen（TCP 回环与 AF_UNIX bind 均 EPERM），探针自动改用 `socket.socketpair()` 承载**真实** HTTP/1.1 分帧、`SimpleXMLRPCRequestHandler` 与 `SimpleXMLRPCDispatcher` 回调；在允许本地绑定的主机上同一脚本会自动使用 `127.0.0.1` TCP。

## 总览: 10/10 个隔离进程场景通过门控

| 编码 | 初始化模式 | 后端 | 客户端结果 | 实际解析器 | 响应流/限额 | 回调 | 判定 |
|---|---|---|---|---|---|---|---|
| plain | `baseline` | socketpair | 'xmlrpc-58428-short-ok' | `ExpatParser` | identity(无包装) | ok | ✅ PASS |
| plain | `both` | socketpair | 'xmlrpc-58428-short-ok' | `DefusedExpatParser` | identity(无包装) | ok | ✅ PASS |
| plain | `wrap-only` | socketpair | 'xmlrpc-58428-short-ok' | `ExpatParser` | identity(无包装) | ok | ✅ PASS |
| plain | `parser-only` | socketpair | 'xmlrpc-58428-short-ok' | `DefusedExpatParser` | identity(无包装) | ok | ✅ PASS |
| plain | `rollback` | socketpair | patched='xmlrpc-58428-short-ok' / rollback='xmlrpc-58428-short-ok' | `DefusedExpatParser → ExpatParser` | DefusedGzipDecodedResponse(未实例化) → GzipDecodedResponse(未实例化) | ok | ✅ PASS |
| gzip | `baseline` | socketpair | 'xmlrpc-58428-short-ok' | `ExpatParser` | GzipDecodedResponse limit=<no limit attribute> | ok | ✅ PASS |
| gzip | `both` | socketpair | 'xmlrpc-58428-short-ok' | `DefusedExpatParser` | DefusedGzipDecodedResponse limit=31457280 | ok | ✅ PASS |
| gzip | `wrap-only` | socketpair | 'xmlrpc-58428-short-ok' | `ExpatParser` | DefusedGzipDecodedResponse limit=31457280 | ok | ✅ PASS |
| gzip | `parser-only` | socketpair | 'xmlrpc-58428-short-ok' | `DefusedExpatParser` | GzipDecodedResponse limit=<no limit attribute> | ok | ✅ PASS |
| gzip | `rollback` | socketpair | patched='xmlrpc-58428-short-ok' / rollback='xmlrpc-58428-short-ok' | `DefusedExpatParser → ExpatParser` | DefusedGzipDecodedResponse/limit=31457280 → GzipDecodedResponse/limit=<no limit attribute> | ok | ✅ PASS |

## 关键观测链（逐场景）

### plain / `baseline` — PASS
- 调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.33 ms)
  - 交给解析器的对象: `xmlrpc.client.ExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 普通响应链核对: HTTP 正文 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==HTTP 正文: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(1024, 147), (1024, 0)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17874

### plain / `both` — PASS
- 调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.32 ms)
  - 交给解析器的对象: `defusedxml.xmlrpc.DefusedExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `defusedxml.xmlrpc.DefusedExpatParser` → `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 普通响应链核对: HTTP 正文 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==HTTP 正文: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(1024, 147), (1024, 0)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17876

### plain / `wrap-only` — PASS
- 调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.36 ms)
  - 交给解析器的对象: `xmlrpc.client.ExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 普通响应链核对: HTTP 正文 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==HTTP 正文: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(1024, 147), (1024, 0)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17877

### plain / `parser-only` — PASS
- 调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.36 ms)
  - 交给解析器的对象: `defusedxml.xmlrpc.DefusedExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `defusedxml.xmlrpc.DefusedExpatParser` → `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 普通响应链核对: HTTP 正文 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==HTTP 正文: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(1024, 147), (1024, 0)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17883

### plain / `rollback` — PASS
- 回退身份校验:
  - `FastParser_restored_to_pre_patch_object`: True
  - `FastParser_is_stdlib_none`: True
  - `GzipDecodedResponse_is_original`: True
  - `gzip_decode_client_is_original`: True
  - `gzip_decode_server_is_original`: True
  - `unmonkey_patch_source`: defusedxml.xmlrpc.unmonkey_patch
- 补丁后调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.33 ms)
  - 交给解析器的对象: `defusedxml.xmlrpc.DefusedExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `defusedxml.xmlrpc.DefusedExpatParser` → `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 普通响应链核对: HTTP 正文 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==HTTP 正文: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(1024, 147), (1024, 0)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17884
- `unmonkey_patch()` 后调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.26 ms)
  - 交给解析器的对象: `xmlrpc.client.ExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 普通响应链核对: HTTP 正文 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==HTTP 正文: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(1024, 147), (1024, 0)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17884

### gzip / `baseline` — PASS
- 调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.5 ms)
  - 交给解析器的对象: `xmlrpc.client.ExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 响应包装对象: `xmlrpc.client.GzipDecodedResponse`；构造时采用 limit=`<no limit attribute>`
  - 包装器 read 统计: `[{"asked_bytes": 1024, "returned_bytes": 147, "cumulative_readlength": null, "limit": null}, {"asked_bytes": 1024, "returned_bytes": 0, "cumulative_readlength": null, "limit": null}]`
  - 压缩链核对: 线上 gzip 124B → gunzip 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==gunzip: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(None, 124)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17890

### gzip / `both` — PASS
- 调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.44 ms)
  - 交给解析器的对象: `defusedxml.xmlrpc.DefusedExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `defusedxml.xmlrpc.DefusedExpatParser` → `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 响应包装对象: `defusedxml.xmlrpc.DefusedGzipDecodedResponse`；构造时采用 limit=`31457280`
  - 包装器 read 统计: `[{"asked_bytes": 1024, "returned_bytes": 147, "cumulative_readlength": 147, "limit": 31457280}, {"asked_bytes": 1024, "returned_bytes": 0, "cumulative_readlength": 147, "limit": 31457280}]`
  - 压缩链核对: 线上 gzip 124B → gunzip 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==gunzip: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(31457281, 124)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17891

### gzip / `wrap-only` — PASS
- 调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.48 ms)
  - 交给解析器的对象: `xmlrpc.client.ExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 响应包装对象: `defusedxml.xmlrpc.DefusedGzipDecodedResponse`；构造时采用 limit=`31457280`
  - 包装器 read 统计: `[{"asked_bytes": 1024, "returned_bytes": 147, "cumulative_readlength": 147, "limit": 31457280}, {"asked_bytes": 1024, "returned_bytes": 0, "cumulative_readlength": 147, "limit": 31457280}]`
  - 压缩链核对: 线上 gzip 124B → gunzip 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==gunzip: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(31457281, 124)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17894

### gzip / `parser-only` — PASS
- 调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.43 ms)
  - 交给解析器的对象: `defusedxml.xmlrpc.DefusedExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `defusedxml.xmlrpc.DefusedExpatParser` → `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 响应包装对象: `xmlrpc.client.GzipDecodedResponse`；构造时采用 limit=`<no limit attribute>`
  - 包装器 read 统计: `[{"asked_bytes": 1024, "returned_bytes": 147, "cumulative_readlength": null, "limit": null}, {"asked_bytes": 1024, "returned_bytes": 0, "cumulative_readlength": null, "limit": null}]`
  - 压缩链核对: 线上 gzip 124B → gunzip 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==gunzip: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(None, 124)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17895

### gzip / `rollback` — PASS
- 回退身份校验:
  - `FastParser_restored_to_pre_patch_object`: True
  - `FastParser_is_stdlib_none`: True
  - `GzipDecodedResponse_is_original`: True
  - `gzip_decode_client_is_original`: True
  - `gzip_decode_server_is_original`: True
  - `unmonkey_patch_source`: defusedxml.xmlrpc.unmonkey_patch
- 补丁后调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.48 ms)
  - 交给解析器的对象: `defusedxml.xmlrpc.DefusedExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `defusedxml.xmlrpc.DefusedExpatParser` → `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 响应包装对象: `defusedxml.xmlrpc.DefusedGzipDecodedResponse`；构造时采用 limit=`31457280`
  - 包装器 read 统计: `[{"asked_bytes": 1024, "returned_bytes": 147, "cumulative_readlength": 147, "limit": 31457280}, {"asked_bytes": 1024, "returned_bytes": 0, "cumulative_readlength": 147, "limit": 31457280}]`
  - 压缩链核对: 线上 gzip 124B → gunzip 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==gunzip: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(31457281, 124)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17896
- `unmonkey_patch()` 后调用:
  - 客户端返回: `'xmlrpc-58428-short-ok'` (builtins.str, 0.28 ms)
  - 交给解析器的对象: `xmlrpc.client.ExpatParser`；底层 expat: `pyexpat.xmlparser`
  - MRO: `xmlrpc.client.ExpatParser` → `builtins.object`
  - parser.feed 分块长度: [147]；喂入总字节: 147；sha256: `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`
  - 喂入 XML 预览: `b"<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><string>xmlrpc-58428-short-ok</string></value>\n</param>\n</params>\n</methodResponse>\n"`
  - 响应包装对象: `xmlrpc.client.GzipDecodedResponse`；构造时采用 limit=`<no limit attribute>`
  - 包装器 read 统计: `[{"asked_bytes": 1024, "returned_bytes": 147, "cumulative_readlength": null, "limit": null}, {"asked_bytes": 1024, "returned_bytes": 0, "cumulative_readlength": null, "limit": null}]`
  - 压缩链核对: 线上 gzip 124B → gunzip 147B sha256=`a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`；parser 喂入==gunzip: True
  - 底层 HTTPResponse.read 序列 (asked → returned): [(None, 124)]
  - 真实回调记录: method=echo args=["'xmlrpc-58428-short-ok'"] ok=True result='xmlrpc-58428-short-ok' pid=17896

## 上线证据判定

全部 10 个隔离进程场景通过：原入口、两项均启用、两种单项启用、以及补丁→调用→`unmonkey_patch()`→再调用的完整回退，在普通与压缩短响应下均返回同一可复查结果 `xmlrpc-58428-short-ok`，解析器对象与读取限额与部署形态一致。
