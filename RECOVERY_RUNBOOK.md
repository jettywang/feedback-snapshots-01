# Sigstore 签发中断恢复手册：证据区分各服务的最后提交

- 任务编号：FB-20261204-WORK-58369
- 代码基线：sigstore-python `e0e8ee0`（上游 4.6.0，`c2e3f93e0cbc27afdc2a52ed002e16a164c03c48`）
- 演练形态：纯本地替身（无网络），代码在 `recovery_lab/`，实测证据在 `recovery_lab/runs/latest/`
- 复现：`.venv/bin/python -m recovery_lab.demo`；自检：`.venv/bin/python -m pytest -q -o addopts= test/unit/test_recovery_lab.py`

---

## 1. 给值班人的结论（先看这张表）

发布工具“拿到签名、还没保存完整 bundle 就报错”时，**不能凭报错文案决定是否重签**。
按“原制品身份 → 签发请求关联 → 签名状态 → 时间服务 → 透明日志回执 → bundle 文件”的顺序核实证据，
三种典型中断对应三个不同结论：

| 场景 | 中断时已经发生的操作 | 重试前能拿到的关键证据 | 恢复判断 | 正确动作 |
| --- | --- | --- | --- | --- |
| A 签名前停止 | 仅完成制品摘要与请求绑定；Fulcio/签名/TSA/Rekor 均无本请求确认记录（Fulcio 证书签发若发生也不绑定制品） | `client/requests/<id>/request.json`、客户端台账末尾 `fault_injected`；三个服务台账无本请求记录 | `RESTART_FROM_SIGN` | 核对制品 SHA-256 与请求绑定后，用**同一 request_id** 从签名阶段重跑；不会产生重复日志条目 |
| B 日志受理后丢回执 | 签名已生成并持久化、TSA 令牌已取得；**Rekor 已 durable 受理条目**（有 UUID/logIndex/包含证明/SET），但客户端没收到/没保存回执，bundle 未写成 | Rekor 服务台账/线上 `GET entries/<uuid>` 或 `POST entries/retrieve` 可按“制品哈希+签名+证书”查到同一 UUID；客户端台账有 `log_submit_started` + `log_commit_unknown`；本地有 `signing-material.json`、`tsa-token.json` | `RECOVER_LOG_RECEIPT` | 用同一签名材料 `retrieve`（或重放提交收 `409 + Location`）取回**同一 UUID** 回执，验 Merkle/Checkpoint/SET 后重建并原子保存 bundle；**禁止换新密钥重签** |
| C 完整成功 | 四阶段全部闭合，bundle 已落盘 | `bundle_saved` 事件 + bundle 文件及其 SHA-256；独立验证全部通过 | `BUNDLE_COMPLETE` | 不重试，直接交付 bundle 与证据；重复调用只命中已消费回执，bundle 哈希不变 |

题眼（与任务质量评审的反例一致）：**“日志受理后丢回执”和“签名前停止”不能用同一个重试结论**。
实测反例 `04-naive-retry-contrast` 证明：场景 B 后若新开请求重新签名，同一制品会在日志里留下
**两个不同 UUID/entry_key 的条目**，R1 的已受理条目变成没有 bundle 引用的孤儿。

本次演练制品（内容固定，每次运行摘要不变）：

```
app-1.2.3.bin  sha256=5dcc16a5ac5ea926093ce47b72b23ff9d6af1d2ce107d3aa4d28b61eb5f7e62f
```

最近一次实测的完整计数（`recovery_lab/runs/latest/summary.json`）：

| 场景 | 中断诊断 | 恢复后验证 | 签名台账 | Rekor 条目 | TSA 令牌 |
| --- | --- | --- | --- | --- | --- |
| 01 签名前停止 | `RESTART_FROM_SIGN` | 11 项检查全过 | 1 | 1 | 1 |
| 02 丢回执 | `RECOVER_LOG_RECEIPT` | 11 项检查全过 | 1 | 1 | 1 |
| 03 完整成功 | `BUNDLE_COMPLETE` | 全过 | 1 | 1 | 1 |
| 04 错误重签反例 | R1=`RECOVER_LOG_RECEIPT` | R2 bundle 自验通过 | 2 | 2（同制品 2 条） | 2 |

---

## 2. 真实 Sigstore 签发路径：哪些操作在什么时点发生

以下行号对应当前工作区的 `sigstore/` 源码（即任务种子）。演练台的阶段划分与之一一对应。

| # | 阶段 | 真实代码位置 | 输入 → 可确认产物/回执 | 失败语义 | 进程崩溃后的残留 |
| --- | --- | --- | --- | --- | --- |
| S0 | 原制品摘要 | `sigstore/_cli.py:706`（流式 `sha256_digest`）；`sigstore/_utils.py:217` | 制品字节 → SHA-256 `Hashed` | 读文件失败即中止 | 仅发布工具自己的构建记录 |
| S1 | Fulcio 证书（含 CT SCT 校验） | `sigstore/sign.py:252` 调 `_signing_cert()`；`sigstore/sign.py:144`–`sigstore/sign.py:182`（CSR→POST Fulcio→`verify_sct`） | 临时 P-256 密钥 + OIDC 身份 → 短期叶子证书（+ CT 日志 SCT） | 身份/证书过期、网络错误会抛出 | 证书与 SCT 已在 Fulcio/CT 侧；**不绑定制品**，重跑会换密钥换证书，属正常 |
| S2 | 本地签名生成 | `sigstore/sign.py:255`–`sigstore/sign.py:267`：对制品摘要做 ECDSA-P256（`Prehashed(SHA256)`），封装 `MessageSignature` | 制品摘要 + 临时私钥 → DER 签名（base64） | 本地密码学操作，几乎不失败 | **签名只在 `Signer` 进程内存**；CLI 仅在显式 `--signature` 时写盘（`sigstore/_cli.py:733`） |
| S3 | 构造 hashedrekord 请求 | `sigstore/sign.py:270`；`sigstore/_internal/rekor/client.py:284`–`client.py:310` | 制品哈希 + 签名 + 证书 PEM → Rekor proposed entry（`EntryRequestBody`） | 纯本地 | 请求体可由上述材料重建 |
| S4 | 时间服务（RFC3161 TSA） | `sigstore/sign.py:194`–`sigstore/sign.py:201`；`sigstore/_internal/timestamp.py:80`–`timestamp.py:148` | 对 **签名字节** 算 SHA-256 imprint + 随机 nonce → TSA `TimeStampResponse` | **本版本 TSA 失败只 `logger.warning`，不阻断签发**（`sign.py:198-201`） | TSA 侧有签发记录；令牌随后进 bundle 的 `timestampVerificationData` |
| S5 | 透明日志提交与回执 | `sigstore/sign.py:204` → `sigstore/_internal/rekor/client.py:142`–`client.py:170` | POST `/api/v1/log/entries` → `TransparencyLogEntry`：`uuid`、`logIndex`、`integratedTime`、`body`、`inclusionProof`（rootHash/treeSize/hashes/checkpoint）、`signedEntryTimestamp` | 网络/HTTP 错误抛 `RekorClientError`；**服务端可能已提交而响应丢失** | 条目在 Rekor 日志中永久存在；回执是重建 bundle 的关键 |
| S6 | 组装 Bundle v0.3 | `sigstore/sign.py:209` → `sigstore/models.py:587`–`models.py:632` | 证书 + `MessageSignature` + TLog 条目 + TSA 令牌 → 内存 `Bundle`（mediaType `…bundle+json;version=0.3`） | 回执缺 inclusion proof/checkpoint 时 `TransparencyLogEntry._validate` 直接抛 `InvalidBundle`（`sigstore/models.py:92`–`models.py:102`） | 纯内存对象 |
| S7 | Bundle 保存 | `sigstore/_cli.py:743`–`sigstore/_cli.py:745`：`outputs.bundle.open("w")` 后 `print(result.to_json(), …)` | 磁盘 `*.sigstore.json` | **直接截断写、非原子**；写中途报错/杀进程会留下缺失或半截文件 | 可能有 0 字节/截断 bundle；这正是题述“没来得及保存完整 bundle” |

**顺序上的一个关键事实**：在本种子版本里，`_finalize_sign` 的实际顺序是 **S4 TSA → S5 Rekor → S6 组装**（`sigstore/sign.py:194-209`），
与题面枚举的“签名、日志、时间服务”字面顺序不同；不同 sigstore 版本/流程（DSSE、Rekor v2）顺序可能调整。
恢复判断不依赖假设顺序，而依赖每个阶段各自持久化的可确认状态。

### 真实客户端已有的两个“回执识别/收敛”机制

1. **409 + Location 收敛**：重复 POST 同一 proposed entry 时，Rekor 返回 `409` 和 `Location: …/entries/<uuid>`，
   客户端直接 GET 该 UUID 的既有条目返回（`sigstore/_internal/rekor/client.py:157`–`client.py:163`）。
2. **按材料检索**：`RekorEntriesRetrieve.post` 用“制品签名 + 制品哈希 + 签名证书”查询现存条目，
   返回最旧一条（`sigstore/_internal/rekor/client.py:185`–`client.py:230`，文档见 `client.py:190-194`）。

两者的前提都是**同一份签名材料**。进程崩溃后若临时密钥/签名没有持久化、重试又生成新密钥，
这两个机制都匹配不到旧条目——这正是本演练要求“保留原制品与签发请求的关联、重复调用识别自己消费的回执”的原因。

---

## 3. 演练台如何制造并核对三种情形

代码（`recovery_lab/`，均为本地确定性替身，密码学操作全部真实执行）：

- `recovery_lab/evidence.py`：UTC+单调时钟记录、SHA-256、确定性 JSON、原子写、fsync 追加式 JSONL 台账。
- `recovery_lab/doubles.py`：
  - `LocalSigningService`：P-256 叶子证书由本地 Lab Root CA 签发，对制品摘要做 ECDSA 签名；按 `request_id+制品摘要` 幂等返回同一签发；台账 `services/signer/signer-ledger.jsonl`。
  - `LocalRekor`：追加式 Merkle 日志（RFC6962 风格叶子/节点前缀），受理即 durable 落盘，回执含 UUID/logIndex/integratedTime/包含证明/Checkpoint 签名/SET；支持重复材料 `EntryConflict`（模拟 409）、`retrieve(entry_key)`、回执密码学验签；`drop_receipt=True` 时**先提交入账再抛 `ReceiptResponseLost`**。
  - `LocalTSA`：对签名字节的 SHA-256 imprint 签发带 ECDSA 签名的时间令牌，台账 `services/tsa/tsa-ledger.jsonl`。
- `recovery_lab/pipeline.py`：`RecoveryPipeline` 按 S2→S4→S5→S6/S7 编排，每阶段先查磁盘证据再决定复用或调用；
  `diagnose()` 重放台账 + 查询服务台账输出恢复决策；`verify_request()` 用独立路径复核全部密码学关系。
- `recovery_lab/demo.py`：跑四个场景并生成 `EVENT_ORDER.md`、`result.json`、`REPORT.md`、`summary.json`，内置断言，失败退出码非 0。
- 测试：`test/unit/test_recovery_lab.py`（8 个用例，全部通过；与基线 10 个测试合计 18 passed）。

每个场景目录的证据布局：

```
recovery_lab/runs/latest/<scenario>/
├── artifact/app-1.2.3.bin            # 原制品（三场景字节相同 → 同一 sha256）
├── client/
│   ├── events.jsonl                  # 客户端证据台账（所有阶段确认/未知/恢复/消费事件）
│   └── requests/<request_id>/
│       ├── request.json              # 原制品 ↔ 签发请求绑定（request_id/名称/大小/sha256/时间）
│       ├── signing-material.json     # 签名+叶子证书+CA（签名阶段可确认状态，恢复依据）
│       ├── tsa-token.json            # 时间服务令牌
│       └── rekor-receipt.json        # 已消费的日志回执（UUID/证明/SET）
├── services/<signer|rekor|tsa>/*-ledger.jsonl  # 三个服务各自的持久台账与密钥
├── out/app-1.2.3.bin.lab-bundle.json(.sha256)  # 原子落盘的 bundle（v0.3 同构 parts）
├── EVENT_ORDER.md                    # 四台账合并、按单调时钟排序的事件顺序 + 断言
└── result.json                       # 诊断、11 项验证明细、各时点计数、完整时间线
```

### 3.1 场景 A：签名前停止（`01-stop-before-sign`）

故障点：`FaultPlan.before_sign_stop()` 在 `_stage_sign` 调用签名服务**之前**追加 `fault_injected` 并抛 `SimulatedCrash`。
首次尝试的事件顺序（实测骨架，完整带时间/ID 见 `EVENT_ORDER.md`）：

```
1  client 打开签发请求并绑定原制品（request_id + artifact sha256）
2  client 计算原制品 SHA-256 身份
3  client ★ 故障注入：阶段边界停止（point=before_sign）
```

此时三个服务台账记录数均为 0，无 `signing-material.json`、无 bundle。`diagnose()` 输出 `RESTART_FROM_SIGN`。
恢复（新建管线对象模拟新进程、同一 `run_dir`、同一 `request_id`）后的顺序：

```
4  client ── 值班恢复：新管线接手同一请求 ──
5  signer  签名服务签发签名+叶子证书（台账第 1 条）
6  client 签名生成确认并持久化 signing-material.json
7  tsa     TSA 签发时间令牌（第 1 条）
8  client 时间令牌持久化
9  client 提交 hashedrekord
10 rekor   条目 durable 受理（log_index=0，第 1 条）
11 client 回执验签通过并落盘 rekor-receipt.json（source=submit）
12 client 登记 receipt_consumed
13 client bundle 原子落盘（同一次运行内恢复与重复调用的 bundle SHA-256 完全相同，
   具体哈希见该场景 `result.json` 的 `repeat_call.bundle_sha256_equal` 与验证明细；
   每次重跑演示因回执 UUID/时间随机，哈希会变，这是预期行为）
14 client ── 重复调用 ──
15-17 client 复用签名材料 / TSA 令牌 / 已消费回执（无新服务调用）
18 client 重新原子写同一 bundle，哈希与第 13 步相同
```

核对结果：`verify_request` 11 项全过；重复调用后计数仍为 `signer=1 rekor=1 tsa=1`；最终诊断 `BUNDLE_COMPLETE`。

### 3.2 场景 B：日志受理后丢回执（`02-receipt-lost`）

故障点：`LocalRekor.submit(drop_receipt=True)` **先把条目 append+fsync 进 Rekor 台账、构造好证明/SET，再抛 `ReceiptResponseLost`**；
管线捕获后只追加 `log_commit_unknown`（带 `entry_key` 与服务端 `commit_ref=uuid`），**不登记回执**。这精确对应
“服务端提交成功、响应在网络/解析/进程窗口丢失”。首次尝试顺序：

```
1-2  请求绑定 + 制品摘要
3-4  signer 签发（第 1 条）→ client 确认签名材料
5-6  tsa 签发令牌（第 1 条）→ client 持久化
7    client log_submit_started（entry_key）
8    rekor 条目 durable 受理（回执 UUID 为 64 hex、log_index=0；与第 9 步 `commit_ref` 相同，
     实际值见 `02-receipt-lost/result.json` 中 `attempt1.error` 与时间线第 8 行）
9    client ★ log_commit_unknown：日志已提交但回执丢失（`commit_ref` 即第 8 步的 UUID）
```

中断时 `diagnose()` 的证据链：`request.json` 摘要一致 → `signing-material.json` 验签通过、签名服务台账 1 条
→ TSA 令牌存在 → 客户端有提交与未知事件 → **Rekor 台账按 `entry_key` 查到同一 UUID 条目**、但客户端无
`rekor-receipt.json`/`receipt_consumed` → 决策 `RECOVER_LOG_RECEIPT`。

恢复步骤（`RecoveryPipeline.run` 幂等逻辑）：

1. 加载同一 `request_id`；签名材料存在且密码学绑定校验通过 → `signature_reused`；
2. TSA 令牌存在且 imprint/签名校验通过 → `timestamp_reused`（时间戳是叠加证据，复用即可；真实重试重新申请一个带新 nonce 的令牌也合法）；
3. 日志阶段发现历史 `log_submit_started/log_commit_unknown` → 先 `rekor.retrieve(entry_key)`
   （等价真实 `POST /api/v1/log/entries/retrieve/`）→ 命中第 8 步同一 UUID；
4. `verify_receipt` 核对 Merkle 包含证明、Checkpoint 签名、SET、规范载荷 → 通过后写 `rekor-receipt.json`，
   追加 `log_receipt_confirmed(source=retrieve)` 与 **`receipt_consumed`**（登记 request_id↔entry_uuid 消费关系）；
5. 组装与 Sigstore bundle v0.3 同构的 JSON（messageSignature / verificationMaterial.certificate /
   tlogEntries / timestampVerificationData + 演练关联块），临时文件 + `os.replace` 原子落盘并写 `.sha256`；
6. 独立 `verify_request` 11 项全部 PASS（含“bundle 内嵌回执与已消费回执一致”“TSA imprint 与签名一致”）；
7. 再次重复调用：命中 `rekor-receipt.json` 与消费登记，仅追加 `log_receipt_reused` 事件，
   bundle 哈希不变，服务计数保持 `1/1/1`。

另一个测试 `test_rekor_duplicate_submit_converges_via_409_conflict` 覆盖真实客户端的第二条收敛路径：
对同一材料重复提交 → 替身抛 `EntryConflict(uuid)`（对应 HTTP 409+Location）→ 管线 `get(uuid)` 取回执，
消费登记的 `source=conflict_409_location`。

### 3.3 场景 C：完整成功（`03-success`）

无故障一次跑通，事件顺序为标准闭合链：
`请求绑定 → 制品摘要 → 签名确认 → TSA 确认 → 日志受理 → 回执核对 → receipt_consumed → bundle_saved`。
随后的“恢复式重跑”和“重复调用”两轮都复用全部已持久化产物，bundle 哈希三次一致，
服务台账计数恒为 `1/1/1`。这定义了“正常基线”的事件顺序与幂等行为。

### 3.4 反例 D：丢回执后换新请求重签（`04-naive-retry-contrast`）

R1 复现场景 B 的丢回执；值班人若不恢复 R1，而是为同一制品 `open_request` 得到新 `request_id=R2` 并重新签名：

```
R1: 1-9  绑定 → 签名#1 → TSA#1 → 日志条目#1（受理后丢回执）
R2: 10-12 新请求绑定 + 恢复标记
    13     signer 签发#2（新 request_id → 新叶子密钥/证书/签名）
    15-18  TSA#2 → 日志条目#2（新 entry_key、新 UUID，log_index=1）
    19-21  R2 回执消费、R2 bundle 落盘并自验通过
```

结果：同一制品 SHA-256 在 Rekor 台账中有 **2 个不同 UUID 且不同 entry_key 的条目**；
R1 诊断仍是 `RECOVER_LOG_RECEIPT`，其条目没有任何 bundle 引用（孤儿）。
这就是“按制品身份和记录顺序核实、两种中断不能同一重试结论”的可核对证据。

---

## 4. 值班人重试前核对清单（生产环境照做）

1. **保护现场**：保留发布工具报错堆栈、工作目录、已写出的任何文件（含 0 字节/半截 bundle）、
   工具日志与本次构建号/发布单号。
2. **核实原制品身份**：对制品重算摘要并与发布请求记录比对：
   `shasum -a 256 <artifact>`（演练固定制品为 `5dcc16a5…e62f`）。摘要不一致说明拿错制品，停止重试。
3. **找回签发请求关联**：发布工具应记录 `request_id/构建号 ↔ 制品摘要 ↔ 签名材料位置`。
   演练中该关联在 `client/requests/<request_id>/request.json` 与 `events.jsonl`；生产中对应发布系统的
   签名任务记录、CI 运行 ID、`--bundle` 目标路径。
4. **盘点本地已持久化的签发产物**：
   - bundle 目标路径是否存在、能否被 JSON 解析、是否含 `verificationMaterial.tlogEntries`
     （真实 bundle 可用 `.venv/bin/sigstore verify identity …` 或 `Bundle.from_json` 试加载）；
   - 是否有 `--signature`/`--certificate` 单独产物（`sigstore/_cli.py:733-741` 的写盘顺序在 bundle 之前）；
   - 发布工具自己的签名材料库/密钥缓存（`Signer(cache=True)` 仅在同一进程内复用，进程退出即失效）。
5. **核查透明日志（决定能否安全重试的关键）**，三选一或互相印证：
   - 若手里有 UUID（409 Location、日志、报错里的 Location 头）：
     `curl -s https://rekor.sigstore.dev/api/v1/log/entries/<uuid>`；
   - 用原始 proposed entry（hashedrekord：artifact hash + signature base64 + 证书 PEM base64）检索：
     `curl -s -X POST https://rekor.sigstore.dev/api/v1/log/entries/retrieve/ -H 'Content-Type: application/json' -d '{"entries":[<proposed-entry-json>]}'`；
   - 用**同一份签名材料**重放提交：若条目已存在，Rekor 返回 `409` 与 `Location`，客户端按
     `sigstore/_internal/rekor/client.py:157-163` 收敛到同一 UUID（演练的 `EntryConflict` 分支即此语义）。
   - 核对回执：`logIndex`、`integratedTime`、`logID`、`verification.inclusionProof`
     （`rootHash/treeSize/hashes/checkpoint`）与 `signedEntryTimestamp`；必要时用 sigstore-python
     的 `TransparencyLogEntry._verify` 或直接 `sigstore verify` 验证。
6. **核查时间服务（次要、叠加证据）**：TSA 令牌对签名字节的 imprint；本版本 TSA 失败不阻断签发，
   所以“没有 TSA 令牌”不代表签发失败；令牌缺失可在恢复时补取（新 nonce 新令牌即可）。
7. **按决策树行动**（与 `recovery_lab/pipeline.py::diagnose` 的状态码一一对应）：

```
request.json 不存在？            → NO_REQUEST_BINDING：先重建制品-请求关联
bundle 文件完整且验证通过？       → BUNDLE_COMPLETE：不重试，交付
日志能查到同一材料条目但无消费回执？→ RECOVER_LOG_RECEIPT：取回回执→验证明→重建 bundle
有可验证签名材料但日志无条目？     → RESUME_FROM_LOG：从日志提交继续（TSA 可补）
连签名材料/签名记录都没有？        → RESTART_FROM_SIGN：同一请求从签名阶段重来
```

8. **恢复后的交付校验**：用独立于签发进程的路径验证 bundle（演练 `verify_request` 的 11 项检查
   即清单：制品摘要、bundle 哈希台账一致、messageDigest、请求关联块、证书链+签名、bundle 签名与
   材料一致、Rekor 证明/Checkpoint/SET、条目绑定同一三元组、内嵌回执一致、TSA  imprint+签名、
   内嵌时间戳一致）。生产用 `sigstore verify identity <artifact> --bundle <bundle>`（或对应 `github`/`email` 策略）。

---

## 5. 演练台运行与核对方式

```sh
# 从仓库根目录
.venv/bin/python -m recovery_lab.demo                 # 重建 recovery_lab/runs/latest 全部证据，退出码 0 表示自检全过
.venv/bin/python -m pytest -q -o addopts= test/unit/test_recovery_lab.py
.venv/bin/python -m pytest -q -o addopts= \
    test/unit/test_dsse.py test/unit/internal/rekor/test_checkpoint.py test/unit/test_recovery_lab.py
```

只看结论与顺序：

```sh
cat recovery_lab/runs/latest/REPORT.md
cat recovery_lab/runs/latest/02-receipt-lost/EVENT_ORDER.md   # 丢回执场景
# 值班诊断 CLI：重放证据台账，直接输出决策码与逐条证据
.venv/bin/python -m recovery_lab.inspect recovery_lab/runs/latest/02-receipt-lost
.venv/bin/python -m recovery_lab.inspect recovery_lab/runs/latest/04-naive-retry-contrast
.venv/bin/python -c "import json; s=json.load(open('recovery_lab/runs/latest/summary.json')); \
print(s['all_assertions_passed'], s['all_bundle_verifications_passed'])"
```

代码结构与真实源码的对应注释见 `recovery_lab/__init__.py` 与 `recovery_lab/doubles.py` 模块头。
所有密码学核对（ECDSA 签名、X.509 证书链、Merkle 包含证明、Checkpoint/SET、TSA 令牌）都用
仓库已安装的 `cryptography==50.0.2` 真实运算，不是写死的“成功”标记。

## 6. 边界与对发布工具的加固建议

- 演练替身是**本地模型**：不触网、不调用真实 Fulcio/Rekor/TSA；但阶段顺序、回执字段、
  409/retrieve 幂等语义、bundle parts 结构均按本仓库 4.6.0 源码建模，决策逻辑可直接平移到真实调用。
- 真实事故中进程崩溃会丢失内存里的临时密钥与签名。发布工具应：
  1. 打开签发请求时就持久化 `request_id ↔ 制品 sha256 ↔ 构建号` 关联（演练 `request.json`）；
  2. 签名返回后**立即**把签名与证书原子落盘（或启用 CLI `--signature/--certificate` 并归档），
     再进行 TSA/Rekor；
  3. 每个外部阶段写 append-only 事件台账，区分“已确认”与“提交后结果未知”；
  4. bundle 用临时文件 + `fsync` + `os.replace` 原子发布，避免截断文件被误判为完整产物
     （真实 CLI 当前是直接 `open("w")`，见 `sigstore/_cli.py:743`）；
  5. 重试前先 `retrieve`/409 核查并登记“本请求消费了哪个 UUID 回执”，用 request_id+材料指纹
     做幂等键，而不是每次无条件重新签名。
- 不要把“TSA 没成功”当作签发失败：该版本 TSA 异常被捕获为 warning（`sigstore/sign.py:198`），
  日志受理才是 bundle 可验证性的核心回执。
- 相邻任务 58370 处理历史 bundle 的拆分/回组与跨版本归属；本任务聚焦签发中间动作与重试边界，
  两者的证据（bundle parts、TLog 条目）可以互相衔接。
