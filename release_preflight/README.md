# 离线上架预检（release pre-flight）

隔离发布机的签发配置与根证书可能经由不同通道、不同时间送达。本工具在**完全离线**
的前提下，给值班人员一个可重复的上架检查：确认一份签发配置与一份根证书/签发者材料
**能一起工作**之后，才原子切换当前 signer；任何材料缺失或相容性未知时，保持当前签发
材料与取证状态不动，新材料只进入候选存储。

只依赖 Python 3.11+ 与 `cryptography`（仓库已有依赖），无任何网络访问。

## 状态模型

```
release-state/
├── candidate/<label>/        候选材料区：未证明相容的材料只落在这里
│   ├── signer_config.json
│   ├── issuer_cert.pem
│   ├── issuer_key.pem
│   ├── root_cert.pem
│   ├── manifest.json         每份材料各自的版本号与 SHA-256
│   └── approval.json         组合批准（覆盖整对材料的摘要）
├── releases/<pair-id>/       已上架、不可变的材料对（按四材料摘要派生 ID）
├── current -> releases/...   当前生效 signer（符号链接，原子切换）
├── previous -> releases/...  上一对 signer（回滚目标）
├── trust/approval-ed25519.*  本地组合批准权威密钥
├── audit.log                 哈希链取证日志（追加写，可校验防篡改）
└── .lock                     进程间排他锁（promote/rollback 串行化）
```

关键不变量：

- **候选区与生效区物理隔离**：`preflight` 只读候选区，绝不改写 `current`/`previous`。
- **各自记版本**：`manifest.json` 对四种材料分别记录 `version` 与 `sha256`。
- **组合批准绑定整对摘要**：批准记录签名覆盖四材料摘要，任一材料被替换即失配。
- **切换可回滚**：`promote` 先把旧 `current` 移到 `previous` 再换链接；`rollback` 一步还原。
- **全程留证**：每次 intake / preflight / approve / promote / rollback 均写入哈希链审计日志。

## 相容性检查（全部本地完成）

`preflight` 对一个候选槽依次检查：

1. 四种材料是否齐全（缺任一 → `HOLD`，退出码 2）。
2. `signer_config` 中引用的三个路径是否与存储材料一致。
3. 签发者证书的公钥（SPKI）是否与签发者私钥匹配。
4. 签发者证书是否由根证书签名；根证书是否自签名。
5. 两张证书是否处于有效期内。
6. 用签发者私钥做一次 sign/verify 往返探测。
7. 组合批准是否存在、签名是否有效、是否过期、绑定的材料摘要是否一致。

任一项失败或缺批准，结论为 `HOLD` 且拒绝上架；全部通过才是 `READY`。

## 退出码（便于编排脚本判断）

| 退出码 | 含义 |
| --- | --- |
| 0 | 成功 / preflight 结论为 READY |
| 1 | 本地状态错误（未知槽、无上一对可回滚等） |
| 2 | 材料缺失，无法判断相容性 |
| 3 | 材料齐全但相容性检查失败 |
| 4 | 组合批准缺失、过期或验签失败 |

## 值班操作流程

```sh
export ROOT=/var/lib/release/state
PY=release_preflight/preflight.py

# 一次性初始化 + 生成本地组合批准权威（私钥权限 600）
python "$PY" --root "$ROOT" init
python "$PY" --root "$ROOT" gen-approval-key

# 材料随到随入候选区（label 是这一对材料的槽位名）
python "$PY" --root "$ROOT" intake --label cutover-2026q4 \
  --kind signer_config --file /mnt/inbox/signer_config.json --version 2.0.0
python "$PY" --root "$ROOT" intake --label cutover-2026q4 \
  --kind root_cert     --file /mnt/inbox/root_cert.pem     --version 2.0.0
python "$PY" --root "$ROOT" intake --label cutover-2026q4 \
  --kind issuer_cert   --file /mnt/inbox/issuer_cert.pem   --version 2.0.0
python "$PY" --root "$ROOT" intake --label cutover-2026q4 \
  --kind issuer_key    --file /mnt/inbox/issuer_key.pem    --version 2.0.0

# 只读预检：缺料或不相容时不影响 current
python "$PY" --root "$ROOT" preflight --label cutover-2026q4

# 预检 READY 后，登记组合批准（批准人 + 过期时间）
python "$PY" --root "$ROOT" approve --label cutover-2026q4 \
  --approver oncall-a --expires-at 2027-01-01T00:00:00+00:00

# 再跑一次预检确认 READY，然后原子上架
python "$PY" --root "$ROOT" preflight --label cutover-2026q4
python "$PY" --root "$ROOT" promote  --label cutover-2026q4

# 核对当前 signer 的来源、各材料版本与批准记录
python "$PY" --root "$ROOT" provenance

# 需要时一步退回上一对
python "$PY" --root "$ROOT" rollback
```

所有子命令都支持追加 `--json` 输出结构化结果（如 `status --json`），便于接入监控。

## 接入示例：只在 READY 时切换的编排片段

```sh
#!/bin/sh
set -eu
ROOT=/var/lib/release/state
LABEL=cutover-2026q4

if python release_preflight/preflight.py --root "$ROOT" preflight --label "$LABEL"; then
  python release_preflight/preflight.py --root "$ROOT" promote --label "$LABEL"
  python release_preflight/preflight.py --root "$ROOT" provenance --json
else
  rc=$?
  echo "preflight 未通过（退出码 $rc），保持当前 signer 与取证状态不变" >&2
  exit "$rc"
fi
```

Python 侧直接调用（便于嵌入现有上架工具）：

```python
from release_preflight.preflight import PreflightError, Store

store = Store.open("/var/lib/release/state")
report = store.preflight("cutover-2026q4")
if report.decision == "READY":
    store.promote("cutover-2026q4")
    print(store.provenance())
else:
    raise PreflightError(f"保持现状：{report.decision} / {report.approval_detail}")
```

## 三状态演练

`drill.py` 在临时目录里用合成 PKI 完整演练“先到一份 → 补齐 → 退回上一对”，
并额外演示“齐全但不相容”“齐全但未批准”两种材料如何被挡在候选区：

```sh
python -m release_preflight.drill
```

演练覆盖的断言：

1. **先到一份**：只到 `signer_config` 时 preflight 返回退出码 2，promote 被拒，
   `current` 与 `previous` 不变，材料留在 `candidate/`。
2. **补齐**：其余三份到达后，未批准前仍 `HOLD`（退出码 3/4）；登记组合批准后
   preflight 为 `READY`，promote 原子切换，旧对进入 `previous`。
3. **退回上一对**：`rollback` 把 `current` 还原为 v1，`provenance` 能说清来源、
   各材料版本与批准，审计哈希链校验通过。
4. **负面对照**：签发者私钥与证书不匹配时，即便材料齐全且有批准也被拒绝上架。

## 测试

```sh
python -m pytest -q release_preflight/test_preflight.py
```
