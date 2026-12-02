# 同一硬件句柄恢复后的公钥身份复核（内存服务模型）

任务：签名程序从**已有硬件句柄**恢复（`Signer.from_priv_key_uri(uri, 已批准公钥, handler)`
→ `HSMSigner`），旧日志只打印设备**名字**（token label / URI 里的 `label`）。
本目录用一个**内存 PKCS#11 服务模型**跑通仓库里**未修改的真实 `securesystemslib`
HSM 签名流程**，验证恢复以后发布者如何确定“真正被签名消费的是已经批准的公钥”，
并在**构造（恢复）、导入、首次签名**三个阶段留下结构化公钥核对记录。

- 问题编号：`FB-20261203-WORK-58350`
- 语言/依赖：Python 3.12、`cryptography`（仓库 `.venv` 已装）、`securesystemslib`（editable）
- 不需要真实 HSM、不需要 `python-pkcs11`/`keylet`、不需要网络

## 一键运行

```sh
# 仓库根目录下（使用任务自带 .venv）
.venv/bin/python examples/hardware_identity_recheck/run_example.py
```

只看结论与记录行（少打印逐条 `[KEY-CHECK]`）：

```sh
.venv/bin/python examples/hardware_identity_recheck/run_example.py --quiet
```

重放/重新生成三份假硬件状态记录（确定性密钥与轮换授权签名）：

```sh
.venv/bin/python examples/hardware_identity_recheck/hw_recheck/make_state_records.py
```

运行配套测试（8 个用例，含 CLI 子进程端到端）：

```sh
.venv/bin/python -m pytest -q -o addopts= tests/test_hw_identity_recheck.py
```

## 目录结构

```
examples/hardware_identity_recheck/
├── README.md                     # 本说明
├── run_example.py               # 可跑入口：跑三种状态 + 抖动演示，写 records/
├── states/                       # 三种假的硬件状态记录（交付物之一，JSON）
│   ├── state_01_original_recovered.json   # 状态一：恢复原键
│   ├── state_02_explicit_rotation.json     # 状态二：明确轮换（含旧键对轮换声明的签名）
│   └── state_03_identity_unconfirmed.json  # 状态三：无法确认当前身份（含故障配置）
├── records/                      # 运行后生成的三阶段核对记录（交付物之二，已随跑生成）
│   ├── check_records.jsonl       # 全部 KeyCheckRecord，每行一条
│   ├── run_summary.json          # 三结论汇总与 all_expected_conclusions
│   ├── scenario_01_original_recovered.json
│   ├── scenario_02_explicit_rotation.json
│   ├── scenario_03_identity_unconfirmed.json
│   └── scenario_04_flaky_transient_retry.json
└── hw_recheck/
    ├── memory_pkcs11.py          # 内存硬件服务模型 + 假 pkcs11 模块垫片（真实 ECDSA）
    ├── records.py                # KeyCheckRecord、指纹、状态/结论常量、JSON 落盘
    ├── auditor.py               # 三阶段核对器、验签消费判定、不可用分类与重试
    ├── scenarios.py              # 三个场景编排 + write_evidence()
    └── make_state_records.py     # 确定性生成 states/ 三份记录
tests/test_hw_identity_recheck.py # 配套 pytest
```

## 为什么名字不能作为身份

旧路径里，恢复用的 URI 是 `hsm:2?label=Publisher+HSM+%2315835999`：
`label` 是令牌的**显示名**，`keyid=2` 是槽位号，二者都可以在换键后保持不变
（本例子状态二就是“同名句柄切换”）。而 `HSMSigner.sign()` 返回的
`Signature(self.public_key.keyid, ...)` 中的 keyid 取自**调用方传入的、存储的
批准公钥对象**，并不证明设备当前槽位里还是那把键。因此发布者必须用密码学身份
（`SSlibKey.keyid` = 规范化 JSON `{keytype,scheme,keyval}` 的 SHA-256；
外加 DER SubjectPublicKeyInfo 的 SHA-256 指纹）做钉扎，并以**签名能否被批准公钥
验证**作为“实际消费哪把键”的最终判据。日志改进为同时打印名字与 keyid/指纹前缀：

```
[KEY-CHECK] scenario=state-02-... stage=first_signing handle='Publisher HSM #15835999'
  approved_keyid=48213865e97e013a observed_keyid=b8f74d1590314e79
  status=MISMATCH 首次签名用旧批准公钥验证失败、却能用设备当前轮换键验证通过……
```

## 内存服务模型如何驱动真实签名程序

`memory_pkcs11.py` 实现了 `_hsm_signer.py` 用到的最小 PKCS#11 面：
`pkcs11.lib(path).get_token(...)`、`token.open(user_pin=...)`、
`session.get_key(ObjectClass, KeyType.EC, id=...)`、
`pkcs11.util.biginteger`、`encode_ec_public_key`、`encode_ecdsa_signature`
以及私钥对象的 `sign(digest, Mechanism.ECDSA)`。模型里的密钥是 `cryptography`
真实 P-256 密钥（由状态记录里的 fake seed 确定性派生，状态 JSON 中的 PEM 会与
派生结果互相校验），签名是真实 ECDSA（预哈希摘要 + raw r‖s → DER）。

`install_pkcs11_shim()` 在导入 `securesystemslib.signer` **之前**把假 `pkcs11`
包注册进 `sys.modules`，于是仓库里的 `HSMSigner.import_`、
`Signer.from_priv_key_uri`、`HSMSigner.sign` 全部是**未改动的原代码**，
只是后端换成了内存模型。普通业务调用仍然是原来的 `signer.sign(payload)`，
核对逻辑只在其外围读取公钥与验证签名，不替换签名接口。

故障注入：`MemoryToken.identity_read_failures / private_lookup_failures`
为正整数时，前 N 次读取抛 `HardwareUnavailable`（模拟短时不可用，随后恢复）；
为 `-1` 时整个核对窗口持续不可用。核对器把 `HardwareUnavailable` 归类为
`PENDING_VERIFICATION`（结果待核对），而不是 MATCH/MISMATCH。

## 三阶段核对留痕

每个场景在三个阶段各产出 `KeyCheckRecord`（见 `records/check_records.jsonl`）：

1. **构造 / 恢复（construction）**：`Signer.from_priv_key_uri(uri, 批准键, pin_handler)`
   重建 `HSMSigner`（HSM 构造函数本身不访问设备），随后用真实
   `HSMSigner._find_token/_find_pub_key` 读取句柄**当前公钥**，与批准指纹比对。
2. **导入（import）**：调用真实 `HSMSigner.import_(keyid, label, handler)`
   重新导出公钥，与批准身份比对。
3. **首次签名（first_signing）**：调用原接口 `signer.sign(payload)`，然后：
   - 用**已批准公钥** `approved_key.verify_signature(sig, payload)` —— 回答
     “发布者消费的是不是批准的公钥”；
   - 用**设备当前公钥**（以当前 keyid 包装同一签名字节）再验一次 —— 回答
     “设备实际用哪把键签的”。

附加阶段：轮换授权验签 `rotation_authorization`、重新批准 `reapproval`、
轮换后原接口复签 `post_rotation_signing`、抖动重试 `transient_retry_attempt(s)`
与 `transient_retry`。

## 三种假硬件状态与结论

| 状态记录 | 设备当前键 vs 发布者批准 | 三阶段核对 | 结论（机器码 / 中文） |
| --- | --- | --- | --- |
| `states/state_01_original_recovered.json` | 同一把 K1（seed/指纹一致） | construction/import/first_signing 全 `MATCH`，批准公钥验签通过 | `RECOVERED_ORIGINAL_KEY` —— **恢复原键**：恢复后真正消费的就是已批准公钥 |
| `states/state_02_explicit_rotation.json` | 同名 label+keyid 下已换为 K2；含 K1 对轮换声明的真实 ECDSA 授权签名 | 构造/导入对旧批准为 `MISMATCH`；轮换授权 `MATCH`；重新批准 K2；旧批准验首次签名失败、设备 K2 验签通过；重批后 `post_rotation_signing` 新批准验签通过 | `EXPLICIT_ROTATION_CONFIRMED` —— **明确轮换**：识别同名漂移 → 验证轮换授权 → 显式重新批准 → 以实际验证键为准 |
| `states/state_03_identity_unconfirmed.json` | 键材料存在但服务持续不可读（故障计数 -1） | 三阶段均 `PENDING_VERIFICATION`；`sign()` 原接口仍被调用但同样失败 | `IDENTITY_UNCONFIRMED_PENDING` —— **无法确认当前身份**：不得声称消费了批准键，暂停发布并待恢复后重跑 |
| （附加演示）`state_03` + `flaky_demo` | 前 2 次读取失败、第 3 次恢复 | 2 条 `PENDING` 尝试记录 + 最终 `MATCH` + 恢复后签名验签通过 | `TRANSIENT_OUTAGE_RECOVERED` —— 短时不可用先标记**结果待核对**，重试补齐 |

`records/run_summary.json` 中 `all_expected_conclusions=true` 表示四个运行单元
（三种状态 + 抖动演示）都得到上表预期结论；`run_example.py` 据此返回退出码 0/1。

## 发布者的判定流程（落地建议）

1. 发布侧维护**批准公钥钉扎**：批准记录保存 `SSlibKey.keyid` 与 SPKI 指纹，
   以及对应的 `hsm:` URI（label/keyid 仅作句柄定位）。日志/审计同时打印名字与指纹。
2. 恢复句柄后、首次签名前，在**构造**与**导入**两个时点各做一次当前公钥指纹核对，
   结果写入审计记录；不一致时区分“有授权的轮换”与“未知同名切换”。
3. 首次签名仍走原 `Signer.sign`；发布者用**批准公钥**验证签名作为消费确认。
   若批准键验签失败而设备当前键验签通过，说明实际消费的是另一身份（状态二情形），
   必须走轮换授权 + 重新批准，不能依据 `Signature.keyid` 标签放行。
4. 后端短时不可用导致公钥/签名无法核对时，记录置 `PENDING_VERIFICATION`
   （结果待核对），发布流程不得把“没查到不一致”当作“已确认一致”；重试恢复后
   补齐三阶段记录再发布。

## 与仓库 TKey 机制的对应

`securesystemslib/signer/_tkey_signer.py` 体现同一身份原则：`TKeySigner`
构造时 `TKeySign(...).get_pubkey()` 导出设备当前派生公钥并与传入的批准
`SSlibKey` 比较，不符抛 `KeyMismatchError`；`import_()` 负责首次导出身份；
最终签名仍由 `SSlibKey.verify_signature` 判定实际验证键。本例子选择
HSM/PKCS#11 路径，是因为任务环境未安装 `python-pkcs11` 且无真实硬件，而
内存模型可以**原样驱动 `HSMSigner`**（其构造函数不做设备核对，正好凸显三阶段
留痕的必要性）；核对器与结论策略是方案无关的，同样适用于 TKey/KMS 句柄恢复。
