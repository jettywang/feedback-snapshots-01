# 文件型签名键轮换：可复核更新路径与失败恢复演示

基于 `securesystemslib` 的存储接口（`securesystemslib.storage.StorageBackendInterface`，
生产实现为 `FilesystemBackend`）实现的文件型签名键轮换参考路径。所有密钥材料与更新记录
都通过存储接口写入/读取；更新在同一条 `confirmation.json` 中一次性确认
**文件权限 + 内容身份 + 可用状态**；指针切换是唯一提交点且在文件系统上原子完成。
任何阶段中断后，用全新管理器执行 `recover()` 即可查明当前到底哪份键可用，
失败时原桥接（`KeyBridge`）始终继续用旧键签名。

> 本目录是自包含的演示与测试，不修改 `securesystemslib` 库本身。演示密钥全部为
> 临时生成的 Ed25519 测试键，只存在于 `$TMPDIR` 下的临时目录或内存后端中。

## 运行

在仓库根目录（本仓库自带 `.venv`，已安装 `cryptography` 与 `pytest`）：

```sh
# 端到端演示：5 个场景、37 项检查，退出码 0 表示全部通过
.venv/bin/python -m key_rotation_demo.demo

# 自动化测试（14 项，含一个子进程跑完整 demo 的端到端测试）
.venv/bin/python -m pytest key_rotation_demo/test_rotation.py -q
```

运行后：

- 控制台完整记录保存在 `key_rotation_demo/demo_output.txt`；
- 结构化证据（每项检查、各场景报告、keyid、SHA-256、权限位）写入本次临时根目录下的
  `report.json`，并随仓库附带一份样例 `key_rotation_demo/sample_report.json`；
- 演示结束后临时根目录保留并打印路径，可直接人工复核；确认无误后按提示 `rm -rf` 清理。

## 目录与更新协议

```
<keystore-root>/                 # 目录权限 0700
├── active.json                  # 已提交指针：{generation, keyid, rotation_id}（0600，原子替换）
├── active.json.bak              # 切换前指针备份（回滚来源，0600）
├── active.json.tmp-<rot-id>     # 指针临时文件（recover 时清扫）
├── keys/<generation>/           # 不可变代目录（0700）
│   ├── private.pem              # PKCS#8 PEM 私钥，0600，经 backend.put(restrict=True) 写入
│   ├── public.json              # SSlibKey 序列化（keyid/keytype/scheme/keyval）
│   └── identity.json            # 材料身份：private_pem_sha256 + keyid/算法
└── rotations/<rotation-id>/
    ├── request.json             # 轮换意图（旧/新 keyid、代次）
    ├── staging/private.pem      # 暂存新材料（0600），随后经 get→put 提升
    ├── confirmation.json        # 同一次更新确认：permissions + identity + availability
    └── activated.json           # 指针切换后的激活标记
```

一次轮换（`KeyRotationStore.rotate`）的阶段与崩溃注入点：

1. 写 `request.json` → 注入点 `after-request`；
2. 经存储接口写 `staging/private.pem`（`restrict=True`）→ `after-staging`；
   另有 `FaultyStorageBackend` 可模拟 `put` 中途部分写入（ENOSPC，留下 40 字节截断文件）；
3. 用 `backend.get()` 读回暂存字节、`backend.put()` 写入不可变代 `keys/gen-XXXX/`
   及 `public.json`/`identity.json` → `after-promote`；
4. `_verify_generation()` 从**存储读出的字节**加载签名器，一次性完成三类确认并写
   `confirmation.json` → `after-confirm`；
5. 备份当前指针到 `active.json.bak`，把新指针写到 `active.json.tmp-<rid>`，
   `os.replace` 原子替换 `active.json` 并 fsync 目录 → `before-pointer-swap` /
   `after-pointer-swap`；
6. 写 `activated.json`，重新解析活动指针并返回结果。

## 三类确认如何落在同一条记录

`confirmation.json.checks` 同时包含：

- `permissions`：对根目录、新代目录、`private.pem` 调用 `os.stat`（文件系统后端）
  或后端元数据（内存后端）取实际模式位，要求目录 `0700`、私钥 `0600`；
- `identity`：经 `backend.get()` 读取私钥字节计算 SHA-256，与 `identity.json` 对齐；
  用 `load_pem_private_key` + `CryptoSigner(..., SSlibKey.from_dict(public.json))`
  重建签名器（构造时校验私钥/公钥匹配），并比对签名器读出的 `keyid` 与指针/记录一致；
- `availability`：用该签名器对挑战载荷做真实签名，再用存储中的公钥验证，
  要求 `signature.keyid` 等于新键 keyid。

三项全部为 `ok` 才写 `confirmation.json`；任一项失败则轮换抛出
`RotationVerificationError`，不写确认、不切换指针。

## 失败恢复语义（`KeyRotationStore.recover`）

用**新的管理器实例**打开同一根目录即模拟后端重启：

- 清扫 `active.json.tmp-*` 半提交临时文件；
- 逐个对账 `rotations/`：无有效 `confirmation.json` 的轮换判定中止，
  清理暂存材料并隔离未确认代的私钥/公钥/身份文件（旧指针不动）；
- 重新验证当前 `active.json` 指向的材料：
  - 可用且指针已切换但缺 `activated.json`（`after-pointer-swap` 中断）→
    补记激活标记，roll-forward，新键直接可用；
  - 可用但属于“已确认未切换”（`after-confirm` 中断）→ 列入 `pending_activations`，
    默认 `policy="safe"` 保持原键；复核后调用 `activate_pending(rid)` 完成原子切换；
  - 不可用（如材料被篡改/损坏）→ 验证 `active.json.bak` 指向的旧代，
    原子恢复指针（回滚），原桥接继续签名；`policy="auto"` 时才会自动激活最新已确认轮换。

`KeyBridge` 是稳定的签名桥接：它不缓存/不绑定具体键，每次 `sign()` 都通过存储接口
解析 `active.json` 并读取材料构造签名器，因此轮换完成后同一桥接实例立即使用新键，
恢复后也能从磁盘状态查明“当前到底是哪份键可用”（`resolve_active()` /
`inspect_state()` 返回 generation、keyid、PEM SHA-256、模式位与 usable）。

## 场景与需求对照

| 需求 | 演示/测试位置 | 证据 |
| --- | --- | --- |
| 用 securesystemslib 存储接口写入材料 | `rotation.py` 全部 `put/get/list_folder/...`；`InMemoryBackend` 兼容性场景 | `demo_output.txt` 场景 1/5；`test_bridge_reads_key_material_through_storage_interface` |
| 成功后新键可用 | 场景 1 happy path | 同一 `KeyBridge` 签名 keyid 从旧变新，新签名经存储公钥验证；37 项检查 |
| 失败继续用原桥接 | 场景 2a/2b/2c、场景 3、场景 4 | 恢复后桥接签名 keyid 均为旧键；场景 4 验证备份回滚 |
| 权限/内容身份/可用状态同一次更新确认 | `confirmation.json` | 场景 1 打印完整记录；`test_confirmation_record_bundles_...` |
| 读取模式兼容存储实现 | 读路径只依赖 `StorageBackendInterface.get()` | 场景 5 `InMemoryBackend`；`RecordingBackend` 测试断言 `get(.../private.pem)` 被调用 |
| 替换中断后查明当前可用键 | 场景 2d + `resolve_active/inspect_state` | 重启报告 `generation=gen-0002 keyid=... usable=True` 并补激活标记 |
| 临时目录生成测试键、检查实际权限/目录/签名器身份 | `demo.py` 用 `$TMPDIR` 临时根 + `render_tree()`（`lstat`/`filemode`） | `demo_output.txt` 中 `drwx------`/`-rw-------` 树与 SHA-256、keyid |

## 人工复核一条演示根目录

```sh
ROOT=$(ls -dt "$TMPDIR"/sslib-key-rotation-demo-* | head -1)
find "$ROOT/01-happy-keystore" -exec stat -f '%Sp %z %N' {} \;
cat "$ROOT/01-happy-keystore/active.json"
cat "$ROOT/01-happy-keystore/rotations/*/confirmation.json" | less
.venv/bin/python - <<'PY'
import json, glob, os
root = max(glob.glob(os.environ["TMPDIR"] + "/sslib-key-rotation-demo-*"), key=os.path.getmtime)
r = json.load(open(os.path.join(root, "report.json")))
print("checks:", sum(c["ok"] for c in r["checks"]), "/", len(r["checks"]))
print("latest failure-stage active keyids:",
      [(s["stage"], s["bridge_keyid_after_recovery"][:12]) for s in r["failure_stages"]])
PY
```

## 生产化注意

- 真实部署把 `root` 放在独立、`0700` 的服务账户目录，私钥文件保持 `0600`；
  本演示已用 `os.chmod` 显式加固，`FilesystemBackend.put(restrict=True)` 本身也按 `0600` 创建。
- 测试用 Ed25519 仅为速度；协议与算法无关，`CryptoSigner.generate_rsa/generate_ecdsa`
  或 `Signer.from_priv_key_uri("file2:...")` 的材料同样可接入（确认逻辑按 SSlibKey scheme 验证）。
- 若密钥来自 KMS/HSM，应把“材料写入”替换为对应 `StorageBackendInterface`/Signer 适配，
  保留“确认记录 + 指针提交 + 恢复对账”的状态机即可。
- 建议把 `confirmation.json` 与 `report.json` 接入部署审计日志/工单；`recover()` 的
  `policy` 选择（safe 人工激活 vs auto 前滚）应由运维流程决定。
- 演示中的崩溃是进程内钩子 + 新管理器实例模拟重启；指针切换本身使用 `os.replace`
  原子语义，配合目录 fsync，覆盖了替换窗口的真实崩溃面。

## 文件清单

- `key_rotation_demo/rotation.py`：轮换协议、存储后端、故障注入包装、内存后端、桥接。
- `key_rotation_demo/demo.py`：可运行的五场景演示与证据报告。
- `key_rotation_demo/test_rotation.py`：pytest 套件（14 项）。
- `key_rotation_demo/demo_output.txt`：最近一次 37/37 通过的完整运行记录。
- `key_rotation_demo/sample_report.json`：最近一次运行的结构化证据样例（仅 keyid/哈希/模式，无私钥内容）。
