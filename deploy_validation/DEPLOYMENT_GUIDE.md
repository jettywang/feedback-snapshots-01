# XML-RPC 客户端加固部署选择说明

- 任务编号: FB-20261205-WORK-58428
- 适用对象: 只在内网运行、使用 `defusedxml.xmlrpc` 补丁接口加固的 Python XML-RPC 客户端
- 补丁接口基线: 仓库种子提交 `f5c23c3`（defusedxml `0.8.0rc2`，上游 `c744588`），接口文件 `defusedxml/xmlrpc.py`
- 验证环境: Python `3.12.11`（仓库 `.venv`）、`pyexpat`/Expat `2.6.3`、macOS arm64
- 配套证据: `deploy_validation/evidence/REPLAY_REPORT.md`、`deploy_validation/evidence/ATTACK_REPORT.md`、`deploy_validation/evidence/summary.json`、`deploy_validation/evidence/attack_summary.json` 及逐场景 `record_*.json`、`evidence/logs/`

本说明的所有结论都由 `deploy_validation/` 下的隔离进程回放产生，可用 `bash deploy_validation/run_all.sh` 一键复跑。

---

## 1. 结论速览

- 当前补丁接口由**两个相互独立、可分别启用的加固层**组成，外加一个一次性安装器 `monkey_patch()`：
  - **解析层 P**：`DefusedExpatParser`，替换 `xmlrpc.client.FastParser`，在 DTD/实体/外部引用处主动抛异常。
  - **响应包装/读取限额层 W**：`DefusedGzipDecodedResponse` 与 `defused_gzip_decode`，替换 `xmlrpc.client.GzipDecodedResponse` 与 `xmlrpc.client.gzip_decode`，默认把 gzip 读取/解压限制在 `MAX_DATA = 30 MiB`。
- 推荐上线形态是**方案 A：进程启动时调用一次 `defusedxml.xmlrpc.monkey_patch()`，两层全启**。在本次隔离回放中，普通短响应与 gzip 短响应在「原入口 / 两项全启 / 只开 W / 只选 P / 补丁后完整回退」共 10 个独立进程场景里全部返回同一结果，门控 `10/10` 通过；恶意响应端到端差分 `5/5` 符合预期。
- 只开 W 或只选 P 时，普通短响应都能照常成功，但**实际生效对象与覆盖边界不同**，部署依据见第 4 节的决策表；不能因为「调用成功」就推定两层都已覆盖。
- 完整回退接口 `unmonkey_patch()` 已在同一隔离进程内验证：补丁后调用成功 → 回退 → 五项全局身份还原全部为真 → 回退后调用经 stdlib 原对象成功，`plain` 与 `gzip` 各一组。
- 具备第 8 节列出的证据状态后，方案 A 有足够证据上线；上线前仍需在预发对**真实内网端点**补一次只读冒烟（本回放的服务端是真实 stdlib XML-RPC 栈 + 真实回调，但不是生产服务）。

---

## 2. 当前补丁接口的实际契约

### 2.1 解析层 P：`DefusedExpatParser`

`defusedxml/xmlrpc.py:100` 定义：

```python
class DefusedExpatParser(ExpatParser):
    def __init__(self, target, forbid_dtd=False, forbid_entities=True, forbid_external=True):
```

- 默认 `forbid_entities=True`：设置 expat 的 `EntityDeclHandler` 与 `UnparsedEntityDeclHandler`，遇到任何实体声明即抛 `defusedxml.common.EntitiesForbidden`（`defusedxml/xmlrpc.py:118`）。billion laughs、二次爆炸等都在实体声明阶段被截断。
- 默认 `forbid_external=True`：设置 `ExternalEntityRefHandler`，外部实体引用抛 `ExternalReferenceForbidden`（`defusedxml/xmlrpc.py:127`）。
- 默认 `forbid_dtd=False`：允许 `DOCTYPE` 声明本身；只有显式传 `forbid_dtd=True` 时，`StartDoctypeDeclHandler` 才抛 `DTDForbidden`（`defusedxml/xmlrpc.py:115`）。合法 XML-RPC 响应不含 DTD/实体，因此默认配置对正常协议流量零影响（第 3 节实测结果逐字节一致）。
- 进入客户端解析路径的方式：`monkey_patch()` 执行 `xmlrpc_client.FastParser = DefusedExpatParser`（`defusedxml/xmlrpc.py:132`）。标准库 `xmlrpc.client.getparser()` 在本环境（Python 3.9/3.10/3.11/3.12/3.13 均实测）中模块级 `FastParser` 初始为 `None`，最终由 `Transport.getparser()` 走 `ExpatParser(target)` 兜底；补丁后 `getparser()` 改为实例化 `DefusedExpatParser(target)`。回放观测到的对象 MRO 为：
  - 未启用 P：`xmlrpc.client.ExpatParser` → `builtins.object`，底层 `pyexpat.xmlparser`（Expat 2.6.3）。
  - 启用 P：`defusedxml.xmlrpc.DefusedExpatParser` → `xmlrpc.client.ExpatParser` → `builtins.object`，底层仍是 `pyexpat.xmlparser`。

### 2.2 响应包装/读取限额层 W

`defusedxml/xmlrpc.py:33`：

```python
MAX_DATA = 30 * 1024 * 1024  # 30 MB；-1 或更小关闭限制
```

- `DefusedGzipDecodedResponse(response, limit=None)`（`defusedxml/xmlrpc.py:61`）：`limit is None` 时取模块全局 `MAX_DATA`（实测实例 `limit = 31457280`）。
  - 构造时先在原始 HTTP 响应上预读 `response.read(limit + 1)`（`defusedxml/xmlrpc.py:76`）。真实客户端 `parse_response` 只以一个参数构造包装器，因此实测底层读取参数为 **`asked_bytes = 31457281`**；若线上 gzip 字节超过限额，构造即抛 `ValueError("max payload length exceeded")`。
  - 流式 `read(n)`（`defusedxml/xmlrpc.py:83`）按累计解压字节 `readlength` 封顶，超过 `limit` 抛 `ValueError("max payload length exceeded")`。实测短响应的包装器读序列为 `(1024 → 147, cumulative=147)`、`(1024 → 0)`。
- `defused_gzip_decode(data, limit=None)`（`defusedxml/xmlrpc.py:36`）是同一限额语义的函数版，被安装到 `xmlrpc.client.gzip_decode` 与 `xmlrpc.server.gzip_decode`；后者用于服务端解码 gzip **请求体**（`xmlrpc/server.py` 的 `decode_request_content`）。纯客户端进程里该替换不处于响应路径，但同进程若也提供 XML-RPC 服务则一并受保护。
- 标准库 `Transport.parse_response` 的分支决定 W 是否介入：仅当响应头 `Content-Encoding: gzip` 时才 `GzipDecodedResponse(response)`；普通表示直接 `stream = response`（`http.client.HTTPResponse`），随后循环 `while data := stream.read(1024): p.feed(data)`。
  - 因此**普通（identity）响应路径即使全启补丁也没有客户端侧总字节限额**，只有 1024 字节分块读取与解析层的实体/DTD 拦截；大体积普通响应的资源上限要靠内网信任、网关/反代的 `Content-Length`/体大小策略兜底。这是部署前必须知道的覆盖边界。
  - 对照：本环境 stdlib 3.12.11 的 `gzip_decode(data, max_decode=20971520)` 已自带 20 MiB 限额，但客户端 gzip **响应**走的是 `GzipDecodedResponse` 类，该类仍是构造时 `response.read()` 无参全读、无 `limit` 属性（实测 `asked=None → 124`），所以 W 层对响应路径仍然必要。

### 2.3 安装器与回退器的四个替换点

| 模块全局 | `monkey_patch()` 安装值 | `unmonkey_patch()` 还原值 |
|---|---|---|
| `xmlrpc.client.FastParser` | `DefusedExpatParser` | `None`（`defusedxml/xmlrpc.py:140`） |
| `xmlrpc.client.GzipDecodedResponse` | `DefusedGzipDecodedResponse` | 导入时保存的 `_OrigGzipDecodedResponse` |
| `xmlrpc.client.gzip_decode` | `defused_gzip_decode` | `_orig_gzip_decode` |
| `xmlrpc.server.gzip_decode` | `defused_gzip_decode` | `_orig_gzip_decode` |

`monkey_patch()` 本身幂等（重复调用只是再次赋同一组类/函数）。补丁是**进程内模块全局**替换：在进程启动、创建任何 `ServerProxy` 之前调用一次即可；之后所有线程、所有 `ServerProxy` 的新 RPC 都按新全局选择对象。多进程部署时每个 worker 进程都要在启动初始化中调用。

---

## 3. 正常短响应：普通表示与压缩表示的逐项核对

回放使用同一个真实业务回调 `echo(text)`：服务端是真实 `xmlrpc.server.SimpleXMLRPCRequestHandler` + `SimpleXMLRPCDispatcher`，注册的真实函数为 `def cb_echo(text): return text`；客户端通过真实 `xmlrpc.client.ServerProxy` 入口调用，参数与预期结果都是固定短串：

```
MARKER = "xmlrpc-58428-short-ok"
```

两种线上表示由同一服务端栈产生：普通模式保持上游 `encode_threshold = 1400`，短信封不压缩；压缩模式用 `encode_threshold = 0` 的 handler 子类强制对同一短信封做 gzip（客户端默认发送 `Accept-Encoding: gzip`）。

**普通响应（identity）实际 XML 信封，147 字节，sha256 `a765cdf34185598eb82bdd99d3ebcd1e433f4b8a2c05f36eeba9e9f632b85507`：**

```xml
<?xml version='1.0'?>
<methodResponse>
<params>
<param>
<value><string>xmlrpc-58428-short-ok</string></value>
</param>
</params>
</methodResponse>
```

**压缩表示**：同一 147 字节信封经 gzip 后线上 124 字节；独立 `gzip.decompress` 得到 147 字节且 sha256 与普通信封完全相同。

### 3.1 核对矩阵（数字均来自 `evidence/record_*.json`）

| 编码 | 初始化模式（独立进程） | 实际交给解析器的对象 | `parser.feed` 分块 / 喂入字节 | 喂入字节与链路核对 | 响应流对象与采用的读取限额 | 底层 `HTTPResponse.read` 序列 | 客户端结果 / 真实回调 |
|---|---|---|---|---|---|---|---|
| plain | `baseline` 原入口 | `xmlrpc.client.ExpatParser`（底层 `pyexpat.xmlparser`） | `[147]` / 147 | 喂入 == HTTP 正文，sha 同上 | 不实例化 gzip 包装（`Content-Encoding: ''`） | `(1024→147),(1024→0)` | `'xmlrpc-58428-short-ok'`；服务端 `echo` 收到 `"xmlrpc-58428-short-ok"` 并原样返回 |
| plain | `both` 两项全启 | `defusedxml.xmlrpc.DefusedExpatParser`（MRO 含 stdlib `ExpatParser`） | `[147]` / 147 | 喂入 == HTTP 正文，sha 同上 | 不实例化包装 | `(1024→147),(1024→0)` | 同上，逐字节一致 |
| plain | `wrap-only` 只开 W | `xmlrpc.client.ExpatParser`（`FastParser` 未改） | `[147]` / 147 | 喂入 == HTTP 正文 | 不实例化包装——**W 对普通响应不在路径上** | `(1024→147),(1024→0)` | 同上 |
| plain | `parser-only` 只选 P | `defusedxml.xmlrpc.DefusedExpatParser` | `[147]` / 147 | 喂入 == HTTP 正文 | 不实例化包装 | `(1024→147),(1024→0)` | 同上 |
| gzip | `baseline` 原入口 | `xmlrpc.client.ExpatParser` | `[147]` / 147 | 喂入 == `gunzip(线上124B)`，sha 同上 | stdlib `xmlrpc.client.GzipDecodedResponse`，**无 `limit` 属性、无限额** | `(None→124)`（构造时无参 `read()` 全读） | 同上；回调记录一致 |
| gzip | `both` 两项全启 | `DefusedExpatParser` | `[147]` / 147 | 喂入 == `gunzip(124B)`，sha 同上 | `DefusedGzipDecodedResponse`，**`limit=31457280`（30 MiB）**；包装器读 `(1024→147,cum=147),(1024→0)` | `(31457281→124)`（即 `limit+1` 预读） | 同上 |
| gzip | `wrap-only` 只开 W | `xmlrpc.client.ExpatParser` | `[147]` / 147 | 喂入 == `gunzip(124B)` | `DefusedGzipDecodedResponse`，**`limit=31457280`**，读统计同 both | `(31457281→124)` | 同上 |
| gzip | `parser-only` 只选 P | `DefusedExpatParser` | `[147]` / 147 | 喂入 == `gunzip(124B)` | stdlib `GzipDecodedResponse`，**无限额** | `(None→124)` | 同上 |
| plain/gzip | `rollback`（每编码一个进程，进程内两阶段） | 补丁阶段 `DefusedExpatParser` → 回退后 `xmlrpc.client.ExpatParser` | 两阶段均 `[147]`/147，sha 相同 | 两阶段链路核对均 True | gzip：补丁阶段 `Defused.../limit=31457280` → 回退后 stdlib 无界；plain：两阶段均无包装 | gzip：`(31457281→124)` → `(None→124)` | 两阶段结果均为 MARKER；同一 pid 内回调各一条 |

要点：

1. **「实际交给客户端解析的对象」是从 `Transport.getparser()` 的返回值和实例 `feed` 钩子观测到的**，不是按配置推断；每条 JSON 记录都保存了 parser 类全名、MRO、底层 expat 类型、每个 feed 块长度、喂入字节总长与 sha256、前 200 字节预览。
2. **「采用的读取限额」由底层 `HTTPResponse.read` 的实参和包装器 `limit` 双重佐证**：P 层不改变读取方式（始终 1024 分块）；W 层在 gzip 路径把读取边界明确为 30 MiB（预读 `limit+1`、累计解压封顶），而未启用 W 的 gzip 路径是无参全读、无上限。
3. 四种初始化下普通短响应的解析输入完全相同（同一 sha256），说明补丁对正常 XML-RPC 协议语义无回归。

---

## 4. 部署形态选择与各自依据

### 4.1 决策表

| 形态 | 初始化动作 | 实测生效对象 | 实测读取限额 | 能挡住 | 残余风险 / 不覆盖 | 选择依据 |
|---|---|---|---|---|---|---|
| **D 原入口** | 不调用任何补丁 | stdlib `ExpatParser`；gzip 时 stdlib `GzipDecodedResponse` | plain：1024 分块、无总限；gzip：无参 `read()` 全读、无 limit | 仅依赖 stdlib/expat 自带缓解（本机 Expat 2.6.3） | 实体/DTD/外部引用无 defused 显式拒绝；gzip 解压炸弹无本层限额。攻击差分中实体响应被展开，客户端得到 `'PWNED-58428'` | 只作为**功能基线与回退目标**，不作为加固上线形态 |
| **B 只开响应包装 W** | 手动替换 3 个 gzip 全局（见 4.2），不动 `FastParser` | gzip 响应流为 `DefusedGzipDecodedResponse`；解析器仍是 stdlib `ExpatParser` | gzip：`limit=30 MiB`，预读 `31457281`，累计解压封顶；plain：仍 1024 分块无总限 | gzip 解压炸弹、超大 gzip 响应/请求；30 MiB 上限可配 | XML 实体/XXE 仍走 stdlib 行为——攻击差分 `attack_entity_wrap-only` 实测普通恶意响应被展开并返回 `PWNED-58428`；普通（identity）大响应无客户端总限 | 宿主已占用/自定义 parser 选择（自研 `Transport.getparser`、特殊 Unmarshaller），替换 `FastParser` 有兼容性顾虑；或当前主要威胁是压缩炸弹/大响应且响应均为 gzip |
| **C 只选 XML parser P** | 仅 `xc.FastParser = DefusedExpatParser`（见 4.2） | 解析器为 `DefusedExpatParser`；gzip 流仍是 stdlib 无界包装 | plain：1024 分块；gzip：无界 `read()` | DTD 内实体声明、billion laughs/二次爆炸、外部实体引用——攻击差分 `attack_entity_parser-only` 与 `attack_bomb_both` 均在真实入口抛 `EntitiesForbidden` | gzip 解压炸弹/超大压缩响应的内存风险仍在（`gzip/parser-only` 记录为 stdlib 无 limit）；普通响应文本总量无客户端 cap | 链路已有网关/传输层大小限制、响应以普通短报文为主，或无法/不应更换响应流；首要目标是 XXE/XML 实体攻击 |
| **A 两项全启（推荐）** | `dx.monkey_patch()` 一次 | `DefusedExpatParser` + `DefusedGzipDecodedResponse`（+ 两个 `gzip_decode`） | P 的分块读取 + W 的 30 MiB 双层限额 | XML 实体/DTD/外部引用攻击 **与** gzip/超大响应资源耗尽 | 普通 identity 响应的总字节仍无客户端累计限额（建议网关兜底）；不覆盖 TLS、认证、服务端自身漏洞等协议外问题 | 内网 XML-RPC 客户端的默认加固形态；功能等价证据 10/10、攻击差分 5/5、仓库测试全绿 |

### 4.2 两种单项启用的最小接口用法

只开 W（响应包装/读取限额层）：

```python
import xmlrpc.client as xc
import xmlrpc.server as xs
from defusedxml.xmlrpc import DefusedGzipDecodedResponse, defused_gzip_decode

xc.GzipDecodedResponse = DefusedGzipDecodedResponse
xc.gzip_decode = defused_gzip_decode
xs.gzip_decode = defused_gzip_decode   # 同进程提供 XML-RPC 服务时才需要
# 不修改 xc.FastParser：getparser() 仍选择 stdlib ExpatParser
```

只选 P（XML parser 层）：

```python
import xmlrpc.client as xc
from defusedxml.xmlrpc import DefusedExpatParser

xc.FastParser = DefusedExpatParser     # getparser() 随后用 DefusedExpatParser(target)
# 不修改 GzipDecodedResponse：gzip 响应仍走标准库包装
```

不做全局替换、只在自定义 Transport 中使用解析器的外科用法：

```python
import xmlrpc.client as xc
from defusedxml.xmlrpc import DefusedExpatParser

class HardenedTransport(xc.Transport):
    def getparser(self):
        target = xc.Unmarshaller(
            use_datetime=self._use_datetime,
            use_builtin_types=self._use_builtin_types,
        )
        return DefusedExpatParser(target), target

proxy = xc.ServerProxy("http://intranet.example/RPC2", transport=HardenedTransport())
```

也可以直接按仓库测试的方式实例化 `DefusedExpatParser(target, forbid_dtd=True, ...)` 与 `DefusedGzipDecodedResponse(response, limit=...)`，把限额/严格度按调用点参数化。

### 4.3 选择建议

- 没有特殊兼容性约束时选 **A**：两层防御的失效模式互不重叠，且回放证明正常流量与原入口结果完全一致。
- 若运行框架已经接管 XML-RPC parser（例如自定义 `Transport.getparser` 或厂商 SDK 固定了解析链），选 **B** 先拿到压缩/大小限额，并把 P 作为后续改造项；在接受「普通响应 XML 实体面仍在」的前提下记录该残余风险。
- 若出口/入口网关已强制响应体大小上限、且内网服务响应都是短普通报文，选 **C** 可以最小改动消除 XXE/实体爆炸；但只要存在 gzip 响应，就应补 W（即升级到 A）。
- 无论选 B 还是 C，上线验收都必须像本回放一样**从实际对象确认覆盖**（打印/观测 `type(transport.getparser()[0])` 与 `xmlrpc.client.GzipDecodedResponse`），因为「普通调用成功」对四种形态都成立，不构成覆盖证据。

---

## 5. 初始化操作手册

1. 依赖与版本：部署环境安装与本基线一致的 `defusedxml`（工作区为可编辑安装，版本 `0.8.0rc2`；`setup.py` 支持 Python 3. 系列）。确认目标解释器可 `import defusedxml.xmlrpc`。
2. 时机：在进程启动初始化阶段、创建第一个 `xmlrpc.client.ServerProxy` 之前调用；每个 worker/进程各一次。
3. 限额调优（可选）：默认 `MAX_DATA = 30 MiB` 对短响应绰绰有余。若内网存在合法的大 gzip 响应（如批量数据），在 `monkey_patch()` 前或流量前设置 `dx.MAX_DATA = 业务最大解压字节数（建议留余量）`；`DefusedGzipDecodedResponse` 与 `defused_gzip_decode` 都在调用时读取该模块全局。不要设为 `-1`，除非有独立的网关大小限制。
4. 启动自检（建议作为健康检查的一部分）：

```python
from defusedxml import xmlrpc as dx
import xmlrpc.client as xc

dx.monkey_patch()
assert xc.FastParser is dx.DefusedExpatParser
assert xc.GzipDecodedResponse is dx.DefusedGzipDecodedResponse
assert xc.gzip_decode is dx.defused_gzip_decode
```

5. 业务侧保持原有 `ServerProxy` 调用方式不变；补丁对调用方透明，返回值仍是标准 Python 类型（回放中 `echo` 返回 `builtins.str`，`add` 等注册回调同理）。
6. 异常处理：限额命中抛内置 `ValueError`（消息含 `max ... length exceeded`）；XML 攻击抛 `defusedxml.common.DefusedXmlException` 子类（`DTDForbidden`/`EntitiesForbidden`/`ExternalReferenceForbidden`，均为 `ValueError` 子类）。客户端应捕获、记录方法名与响应头/长度，**不要对同一恶意/超限载荷盲目重试**。

---

## 6. 正常回退方案（已验证的完整路径）

### 6.1 首选：部署级回退（最干净）

补丁由启动代码显式安装，因此回退优先通过发布/配置完成：关闭加固开关使启动路径不再调用 `monkey_patch()`，或回滚到不含该初始化的版本，然后**重启进程**。进程级全局替换的状态不跨进程残留，重启后即回到 stdlib 原入口（本次在 Python 3.9–3.13 实测 `xmlrpc.client.FastParser` 初始均为 `None`，与 `unmonkey_patch()` 的还原目标一致）。

### 6.2 热回退：`unmonkey_patch()`

需要不重启撤销时，在同一进程调用 `dx.unmonkey_patch()`（`defusedxml/xmlrpc.py:139`）。`rollback` 隔离进程场景的实测身份校验（`evidence/record_plain__rollback.json`、`record_gzip__rollback.json`）全部为真：

- `FastParser_restored_to_pre_patch_object = True`（本环境补丁前就是 `None`）
- `FastParser_is_stdlib_none = True`
- `GzipDecodedResponse_is_original = True`（`is dx._OrigGzipDecodedResponse`）
- `gzip_decode_client_is_original = True`
- `gzip_decode_server_is_original = True`

回退后立即发起的真实调用观测到解析器回到 `xmlrpc.client.ExpatParser`；gzip 响应流回到 stdlib `xmlrpc.client.GzipDecodedResponse`（无 limit、`read()` 无参），普通与压缩两条链路的喂入 sha 仍等于 `a765cdf3…`，客户端结果仍是 `MARKER`，服务端回调正常记录。

注意事项：

- `unmonkey_patch()` 无条件把 `FastParser` 置为 `None`。如果宿主程序在打补丁**之前**自行设置过非 `None` 的 `xmlrpc.client.FastParser`（自定义加速/解析器），热回退会覆盖它；正确做法是补丁前保存引用、回退后手动恢复：

```python
import xmlrpc.client as xc
from defusedxml import xmlrpc as dx

saved_fast_parser = xc.FastParser   # 补丁前保存
dx.monkey_patch()
# ... 运行 ...
dx.unmonkey_patch()
if saved_fast_parser is not None:
    xc.FastParser = saved_fast_parser
```

- 回退影响**新发起**的 RPC；已在解析中的调用持有当次 `parse_response` 内查到的类。长连接/线程场景建议热回退后滚动重启 worker，以获得完全干净的状态。
- 回退后应跑一次第 5.4 的自检反向断言（四个全局不再是 defused 对象）与一次只读冒烟，再恢复流量。

### 6.3 回退演练的复现

```sh
.venv/bin/python deploy_validation/replay_client.py --mode rollback --encoding plain \
  --out deploy_validation/evidence/manual_rollback_plain.json
.venv/bin/python deploy_validation/replay_client.py --mode rollback --encoding gzip \
  --out deploy_validation/evidence/manual_rollback_gzip.json
```

输出 JSON 的 `identity_checks`、`call_patched`、`call_after_rollback` 三段即完整回退证据。

---

## 7. 隔离进程回放设计与复现

- 矩阵编排：`deploy_validation/run_replay.py` 对 `plain/gzip × baseline/both/wrap-only/parser-only/rollback` 共 **10 个组合各启动一个全新解释器进程**运行 `replay_client.py`，进程间不共享任何补丁状态；每个子进程的 pid 记录在案（回退场景的两阶段共享同一 pid，用于证明同进程安装→撤销→再调用）。
- 真实回调与真实入口：探针内启动真实 `xmlrpc.server.SimpleXMLRPCRequestHandler`（HTTP/1.1、Content-Length、`Content-Encoding` 协商）+ `SimpleXMLRPCDispatcher`，注册真实函数 `echo`/`add`；客户端使用真实 `xmlrpc.client.ServerProxy` → `Transport.request` → `parse_response` → `getparser` → `feed` 全链路。服务端把每次回调的方法名、参数 repr、返回值 repr、pid 写入证据。
- 对象/限额观测：自定义 `ObservedTransport.getparser()` 记录真实 parser 对象并实例级包装 `feed`；类级包装 `http.client.HTTPResponse.read` 记录每次读取实参/返回长度/响应状态与编码；包装 gzip 流 `__init__`/`read` 记录类身份、`limit` 与累计读数。所有观测只读，不改变选择与行为。
- 传输后端说明：本任务会话的 macOS Seatbelt 沙箱拒绝 `bind/listen`（TCP `127.0.0.1:0` 与 AF_UNIX `bind` 均返回 `EPERM`），脚本先尝试真实 TCP 回环服务，失败后自动改用 `socket.socketpair()` 承载同一套真实 HTTP 分帧与 XML-RPC 栈（已验证双向 HTTP 交换）。证据中 `server_endpoint.backend = "socketpair"`，TCP 绑定失败原因记录在 `server_fallback_notes`。在允许本地绑定的机器上（或用户在设置中开启 `sandbox.network.allowLocalBinding: true`，立即生效无需重启）重跑，同一脚本会自动使用 `127.0.0.1` TCP，证据结构与门控不变。
- 攻击差分：`deploy_validation/attack_replay.py` 另起 5 个隔离 worker，通过同一真实客户端入口重放恶意响应（内部实体、仓库 `xmltestdata/xmlbomb.xml` billion-laughs 形态），结果见 `evidence/ATTACK_REPORT.md`。

一键复跑（仓库根目录）：

```sh
bash deploy_validation/run_all.sh
# 或分步：
.venv/bin/python deploy_validation/run_replay.py     # 10 场景矩阵 + REPLAY_REPORT.md
.venv/bin/python deploy_validation/attack_replay.py   # 5 个攻击差分 + ATTACK_REPORT.md
```

仓库自带回归（未修改 `defusedxml/` 任何代码）：

```sh
.venv/bin/python tests.py                                   # Ran 93 tests ... OK (skipped=15)
.venv/bin/python -m pytest -q -o addopts= tests.py::TestXmlRpc tests.py::TestDefusedGzip
# 4 passed（含 xmlbomb/quadratic 的 EntitiesForbidden、DTD 开关、gzip 限额边界）
```

> 注：直接用 pytest 收集整个 `tests.py` 时 `tests.py::BaseTests` 的 10 个 `AttributeError` 是该抽象基类被 pytest 误收集的既有现象（`BaseTests` 不实现 `parse`，由具体子类继承）；项目原生入口 `python tests.py` 与 `.feedback/README.md` 指定的聚焦用例均通过。

---

## 8. 什么状态有足够证据上线

建议把以下状态作为方案 A 的上线准入条件（全部满足才放行）：

1. **接口一致性**：目标部署版本的 `defusedxml/xmlrpc.py` 与本基线同构（四个替换点、`MAX_DATA` 默认 30 MiB、异常类型不变）；启动自检第 5.4 节四条断言通过。
2. **功能等价证据**：在目标 Python 3.12.x（最好同时覆盖生产实际小版本）上 `run_all.sh` 全绿——矩阵 `10/10`、攻击差分 `5/5`；普通短响应在所有形态下返回同一结果，且 parser 喂入字节 sha256 与未补丁入口一致（本次为 `a765cdf3…85507`）。
3. **覆盖可观测确认**：验收记录中能从**实际对象**看到 `DefusedExpatParser`（MRO 含 stdlib `ExpatParser`）与 `DefusedGzipDecodedResponse(limit=31457280)`；gzip 路径有 `read(31457281)` 预读与累计限额证据，普通路径确认 1024 分块且不经过包装。
4. **回退证据**：在预发环境完成一次回退演练——优先验证「关开关 + 重启」；若依赖热回退，`unmonkey_patch()` 后五项身份校验为真且回退调用成功；若宿主有自定义 `FastParser`，已按 6.2 保存/恢复。
5. **真实端点冒烟**：在预发（或内网灰度）对**真实 XML-RPC 服务**各做一次只读调用（如 `system.listMethods` 或既有查询方法），分别覆盖普通响应；若服务端启用 gzip 协商，再覆盖压缩响应，核对业务结果与延迟无异常。本回放的服务端是仓库内真实 stdlib 栈与真实回调，但不能替代这一步。
6. **回归与监控**：仓库 `python tests.py` 通过；客户端日志/指标中对 `EntitiesForbidden`/`DTDForbidden`/`ExternalReferenceForbidden` 与 `max ... length exceeded` 有计数和告警，限额值按业务最大响应评估过。

满足 1–4 且 5–6 在预发完成后，方案 A 即处于「有足够证据上线」的状态。若只能部署 B 或 C，应按第 4 节决策表书面记录所接受的残余风险，并把对应缺失层（B 的 XML 解析、C 的 gzip 限额）列入后续加固；若矩阵任一门控失败、真实端点冒烟结果不一致、或回退演练身份校验不为真，则不上线。

---

## 9. 产物清单

- `deploy_validation/replay_client.py`：单场景隔离探针（内置真实 XML-RPC 服务端、对象/限额观测、rollback 两阶段）。
- `deploy_validation/run_replay.py`：10 场景编排 + 门控 + 报告生成。
- `deploy_validation/attack_replay.py`：恶意响应端到端差分（5 个隔离 worker）。
- `deploy_validation/run_all.sh`：一键复跑入口。
- `deploy_validation/evidence/REPLAY_REPORT.md`：矩阵人类可读报告（含逐场景观测链）。
- `deploy_validation/evidence/ATTACK_REPORT.md`：攻击差分报告。
- `deploy_validation/evidence/summary.json`、`attack_summary.json`：机器可读门控结果。
- `deploy_validation/evidence/record_*.json`：每个隔离进程的完整证据（接口快照、对象 MRO、feed/read 序列、sha256、回调记录）。
- `deploy_validation/evidence/logs/*.err.log`、`*.stdout.log`：子进程日志。
