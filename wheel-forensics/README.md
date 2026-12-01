# Wheel 安装目录取证报告：复制对象 vs 本地产生的字节码

- 报告性质：受控演练式可选取证报告（fixture-driven forensic add-on）
- 调查对象：一个**不完整的 wheel 安装目录**（最小包 `ForensicDemo 1.0.0`，含 1 个故意语法错误模块）
- 生成日期：2026-12-02（本次实跑 UTC `2026-12-01T22:47:38Z`）
- 主解释器：仓库 `.venv` 的 CPython **3.12.11**（magic `cb0d0d0a`，cache tag `cpython-312`）
- 安装器：本仓库检出的 [`installer` 1.1.0](../src/installer)（editable `.pth` 指向 `../src`）
- 一键复跑：`bash wheel-forensics/run_demo.sh`（约 10–30 秒，全程离线）

> 核心结论：安装目录里 **8 个对象从 wheel 原件逐字节复制**（两份 RECORD 的行哈希全部一致、与 wheel 成员字节三方核对通过）；**3 个 `.pyc` 是安装后在本地字节码阶段产生**（magic/头部/marshal/重编译四重离线核对全部通过）；**1 个字节码对象 `fdpkg/__pycache__/broken.cpython-312.pyc` 未生成**，失败被精确定位在 `bytecode_generate → py_compile → SyntaxError`（`fdpkg/broken.py:15:19`），其源文件本身已正常复制且 RECORD 哈希可核——这正是“不完整”的来源与可解释性。

---

## 1. 取证模型与记录分离原则

Wheel 安装涉及两类性质完全不同的对象，必须用不同证据判定：

| 对象类别 | 产生时机 | 内容来源 | 记录位置 |
|---|---|---|---|
| 复制对象（`.py`/`.txt`/`METADATA`/`WHEEL` 等） | 解包复制阶段 `copy_extract` | wheel zip 成员原样落盘 | **原始 RECORD**（wheel 内构建期清单）与**安装后 RECORD**（安装器落盘后重写） |
| 本地生成对象（`__pycache__/*.cpython-312.pyc`） | 复制完成后的字节码阶段 `bytecode_generate` | 由本地解释器对已落盘 `.py` 编译产生 | `installer` 库写的安装后 RECORD **不登记**它们；只能靠全量清单 + 字节核对认定 |
| 应生成而缺失的对象 | 字节码阶段失败 | 无产物 | 阶段台账中的失败记录（错误类型/坐标/阶段）解释 |

本报告严格遵守“**原始 RECORD 与安装后清单不合成一份**”：

- 原始 RECORD 从 wheel zip 内**逐字节提取**，存为 `evidence/records/wheel-RECORD.original.csv`（sha256 `bdd964a2…22cd6`）。
- 安装后 RECORD 从安装目录 `<root>/forensicdemo-1.0.0.dist-info/RECORD` **原样复制**，存为 `evidence/records/installed-RECORD.postinstall.csv`（sha256 `62158d00…b5b913`）。
- 另有独立的安装根全量扫描清单 `evidence/manifest/postinstall-inventory.jsonl`（含 `.pyc`），以及分析期对账表 `evidence/records/record-reconciliation.tsv`。
- 审计脚本只在内存/报告层 join 两份记录，**从不写出合并 RECORD**（机读结果中显式记录 `"merged_record_written": false`）。

关键机制（读源码确认）：

- `installer/_core.py:101` 显式跳过 wheel 内的 `RECORD` 成员；`installer/destinations.py:274` 的 `finalize_installation` 先用复制时计算的哈希**重写一份安装后 RECORD**（`construct_record_file` 按路径排序行），**然后**才逐记录调用 `_compile_bytecode`；字节码产物不进入 RECORD。
- 因此本流程把字节码拆成独立脚本 `scripts/03_bytecode_stage.py` 显式执行并记账，避免失败被安装器内部 `compileall` 的返回值/警告吞掉阶段信息。

## 2. 复现方法

```bash
# 在仓库根目录执行；默认使用仓库 .venv/bin/python（3.12，已装 editable installer）
bash wheel-forensics/run_demo.sh

# 可选：指定其他 Python（需 >=3.10 且能 import installer；脚本会自行把 ../src 加入 sys.path）
WF_PYTHON=/path/to/python3.12 bash wheel-forensics/run_demo.sh
# 可选：pip 对照默认调用 /Users/apple/miniconda3/bin/python3.11，找不到则自动跳过
WF_PY311=/path/to/python3.11 bash wheel-forensics/run_demo.sh
```

`run_demo.sh` 每次都：

1. `mktemp -d "$TMPDIR/wf-demo-XXXXXX"` 创建**全新临时安装根**（本次为 `/tmp/claude-501/wf-demo-K7sSJb`，实际解析路径 `/private/tmp/claude-501/wf-demo-K7sSJb`）；
2. 用 `scripts/01_build_fixture_wheel.py` 手工组装最小 wheel（确定性 zip 时间戳），wheel 副本归集到 `evidence/wheel/`；
3. 用 `scripts/02_install_with_installer.py` 调 `installer.install` 完成复制 + 安装后 RECORD（先 `validate_record(validate_contents=True)` 校验原始 RECORD），写 `evidence/stages/stage-copy.json`；
4. 用 `scripts/03_bytecode_stage.py` 逐模块 `py_compile(doraise=True, optimize=0)`，写 `evidence/stages/stage-bytecode.json`，并断言“唯一失败恰为 `fdpkg/broken.py`”（不符则退出码 2）；
5. 用 `scripts/04_forensic_audit.py audit` 产出分类、对账、字节核对与 Markdown/JSON 报告；
6. 执行 5 次 `locate` 与 1 次 `trace`（共 6 条链路）并保存文本；
7. 可选运行 `scripts/05_pip_crosscheck.sh`，用真实 pip 26 / Python 3.11 把同一 wheel 装到**另一个**临时目标做对照。

本次运行元数据见 `evidence/run-meta.json`，临时根指针见 `wheel-forensics/demo-root.env`。

也可以对**任意**既有 wheel + 安装目录单独跑审计：

```bash
python wheel-forensics/scripts/04_forensic_audit.py audit \
  --wheel /path/to/pkg-1.0-py3-none-any.whl \
  --root  /path/to/install-root \
  --evidence /path/to/out-evidence \
  [--bytecode-stage stages/stage-bytecode.json]

python wheel-forensics/scripts/04_forensic_audit.py locate \
  --wheel W.whl --root R --target R/fdpkg/alpha.py
python wheel-forensics/scripts/04_forensic_audit.py trace \
  --wheel W.whl --root R --member fdpkg/broken.py
```

## 3. 现场与原件指纹

| 项 | 值 |
|---|---|
| wheel 文件 | `forensicdemo-1.0.0-py3-none-any.whl`（2898 字节） |
| wheel sha256 | `e9ff098941fb15402fef8cd961a5e5b39f272fb98fd9f740ab95627a4706837b` |
| wheel 内原始 RECORD | `forensicdemo-1.0.0.dist-info/RECORD`，8 行，579 字节 |
| 原始 RECORD sha256 | `bdd964a290a40fcb606aef6c4157b414706e4bbaf91ab72c3e3f9377da422cd6` |
| 安装后 RECORD sha256 | `62158d00a8e11dbeaa7d1fd3c2702bad6595ca782c841cc42f1513cca2b5b913` |
| 安装根（临时） | `/tmp/claude-501/wf-demo-K7sSJb/site` |
| 安装器 | `installer 1.1.0`（`workspace/src/installer`），`validate_record` 通过 |

两份 RECORD 的**行内容完全相同**（`record-reconciliation.tsv` 中 8 个路径 `row_fields_identical=True`，哈希字段逐字一致）；两个文件的 sha256 不同仅因为安装器用 `csv` 按路径**重排了行序**（原始顺序 `WHEEL` 在 `RECORD` 前，安装后顺序按字母序 `RECORD` 在 `WHEEL` 前，见下 `diff`）。这恰好说明：它们是两份独立产物，不能互相替代或合并。

```diff
--- wheel-RECORD.original.csv
+++ installed-RECORD.postinstall.csv
@@ 原始第 7 行
- forensicdemo-1.0.0.dist-info/WHEEL,sha256=IcHZqRUK7tF8voZckIa5pdcDepdBp7TQy5QNKqRE5a4,129
8a8
+ forensicdemo-1.0.0.dist-info/WHEEL,sha256=IcHZqRUK7tF8voZckIa5pdcDepdBp7TQy5QNKqRE5a4,129
```

## 4. 发现一：从原件复制的 8 个对象（三方字节核对全部通过）

审计对每个 RECORD 登记对象做三路离线比对：磁盘文件 sha256 ↔ 安装后 RECORD 行哈希 ↔ 原始 RECORD 行哈希 ↔ wheel zip 成员字节。结果全部一致（`evidence/manifest/classification.tsv`、`evidence/audit/audit-report.json`）。

| 安装根相对路径 | 大小 | 磁盘/wheel 成员 sha256（前 16 位） | 原始+安装后 RECORD 哈希字段 | 核对 |
|---|---:|---|---|---|
| `fdpkg/__init__.py` | 385 | `7f20f6aa8133442f` | `sha256=fyD2qoEzRC8Jn-0PZ_Ls_7AjpqfsuSzRv5UGlPI_Jd4` | 全 True |
| `fdpkg/alpha.py` | 306 | `007c37f7d0344ebd` | `sha256=AHw399A0Tr0A7oSaJLlcdAUJV6vHWRqaws2iL6oF9Jk` | 全 True |
| `fdpkg/beta.py` | 309 | `f0f54fc07bab0c45` | `sha256=8PVPwHurDEW80zY_aSagyOrw_ezacvm_XT-dUkJtUh4` | 全 True |
| `fdpkg/broken.py` | 506 | `c8e673ce54536cae` | `sha256=yOZzzlRTbK5WQh6BD-SuOaB4wXD5ETmMffv3llSwPvc` | 全 True |
| `fdpkg/data/seed.txt` | 188 | `d2096c4368aa01f2` | `sha256=0glsQ2iqAfLSbRxYbHs7OriXbT-JPQbLMtUK7C7rMp8` | 全 True |
| `forensicdemo-1.0.0.dist-info/METADATA` | 436 | `4d17c1d9f171d9f0` | `sha256=TRfB2fFx2fBCbRM47e7GKHNJQthm6JhDU722w6j4wb0` | 全 True |
| `forensicdemo-1.0.0.dist-info/WHEEL` | 129 | `21c1d9a9150aeed1` | `sha256=IcHZqRUK7tF8voZckIa5pdcDepdBp7TQy5QNKqRE5a4` | 全 True |
| `forensicdemo-1.0.0.dist-info/RECORD` | 579 | 见上两个 sha256 | 自引用行按 PEP 376 哈希/大小留空 | 记录文件本身为重写产物 |

注意 `fdpkg/broken.py` 虽然导致字节码失败，但其**复制对象身份无瑕疵**：复制阶段只做字节流拷贝，不解析 Python 语法，所以它的磁盘字节、两份 RECORD 哈希、wheel 成员三者完全一致。

功能侧证：用安装根作为 `PYTHONPATH` 导入，`fdpkg` 正常工作——`hello("取证")` 返回 `hello, 取证 from ForensicDemo`，`add(40,2)=42`，`describe([1,2,3])="sum=6"`；`fdpkg.alpha.__cached__` 指向已生成的 `alpha.cpython-312.pyc`。

## 5. 发现二：本地产生的 3 个字节码对象（离线字节核对）

`installer` 库写出的安装后 RECORD 不含任何 `.pyc`；全量清单在 `fdpkg/__pycache__/` 发现 3 个本地产物。审计用**纯离线**手段核对（`evidence/bytecode/pyc-verification.tsv`）：

| 本地字节码对象 | 派生源 | 大小 | pyc sha256（全值见报告） | magic | 时间戳头 | marshal | 代码对象一致 | 重编译整文件一致 |
|---|---|---:|---|:-:|:-:|:-:|:-:|:-:|
| `__init__.cpython-312.pyc` | `fdpkg/__init__.py` | 688 | `3b3ba093…fbb27` | ✅ `cb0d0d0a` | ✅ mtime/size 匹配 | ✅ | ✅ | ✅ |
| `alpha.cpython-312.pyc` | `fdpkg/alpha.py` | 704 | `8a0b7410…b157` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `beta.cpython-312.pyc` | `fdpkg/beta.py` | 620 | `be0e57fb…191f9f` | ✅ | ✅ | ✅ | ✅ | ✅ |

核对方法（脚本 `04_forensic_audit.py::verify_pyc_offline`，可重复）：

1. **头部**：16 字节 PEP 3147/552 头；magic 与审计解释器 `importlib.util.MAGIC_NUMBER` 相同；`flags=0` 为时间戳校验，内嵌 mtime `1796165256` 与源文件 `stat().st_mtime` 一致、内嵌源大小与 `.py` 字节数一致。
2. **反序列化**：`marshal.loads(pyc[16:])` 成功得到 code object，内嵌 `co_filename` 指向本次临时安装根的源路径。
3. **代码级字节等价**：用 `compile(源字节, pyc.co_filename, "exec", dont_inherit=True)` 重新编译，比较 `marshal.dumps` —— 代码对象字节一致。
   - 注：这里必须 `dont_inherit=True`。审计脚本自身带 `from __future__ import annotations`，裸 `compile()` 会继承调用帧的 future 标志，使带注解的夹具模块按“注解字符串化”生成不同字节码（首跑时曾因此得到 `code_eq=False`，定位为核对方法问题而非 pyc 问题；修正后全部 True）。
4. **整文件级字节等价**：在 `$TMPDIR` 临时目录用同一解释器对**指定源文件**再跑一次 `py_compile.compile(optimize=0)`，与现场 `.pyc` 逐字节比较 —— 3 个对象均 `True`（阶段脚本 `03` 的 `offline_recompile_check` 独立做了一遍，结果同为 `full_pyc_byte_identical=True`）。

字节码实物与反汇编已随报告归集：

- 字节码副本：`evidence/bytecode/fdpkg__{__init__,alpha,beta}.cpython-312.pyc`（原始 pyc 的证据副本）
- 独立重编译对照：`evidence/bytecode/recheck/*.recheck.cpython-312.pyc`
- 递归反汇编：`evidence/bytecode/dis/fdpkg__*.dis.txt`（真实 3.12 指令，如 `alpha.add` 为 `LOAD_FAST a / LOAD_FAST b / BINARY_OP + / RETURN_VALUE`）
- Python 3.11/pip 对照字节码：`evidence/bytecode/pip311-pyc/*.cpython-311.pyc`

> 取证含义：`.pyc` 的 magic 与小版本绑定（3.12 与 3.11 互不通用），且时间戳模式 pyc 内嵌源绝对路径与 mtime；因此跨安装根/跨解释器不能直接比 pyc 文件哈希，正确做法是“同解释器 + 同指定源路径”重编译比对（本脚本正是这样做的）。

## 6. 发现三：一次可控的字节码生成失败（阶段被完整保留）

夹具在 `fdpkg/broken.py` 植入唯一语法错误（`scripts/01_build_fixture_wheel.py` 中 `BROKEN_PY`）：

```python
def broken_function(
    first,
    second
):
    return first +          # <- 第 15 行，末尾悬空的二元运算符
```

字节码阶段对 4 个 `.py` 顺序编译，台账 `evidence/stages/stage-bytecode.json` 记录：`modules_total=4, succeeded=3, failed=1, controlled_failure_as_planned=true`。失败条目保留了**具体阶段与完整错误坐标**：

- 阶段：`stage = "bytecode_generate"`，动作 `py_compile.compile(doraise=True, optimize=0)`
- 异常：`py_compile.PyCompileError`，内层 `SyntaxError: invalid syntax`
- 位置：`fdpkg/broken.py` 第 **15** 行、偏移 **19**（end 20），源码文本 `'    return first +\n'`，指示符 `^` 落在行尾
- 期望产物：`<root>/fdpkg/__pycache__/broken.cpython-312.pyc`，`pyc_produced=false`（`py_compile` 失败时不落地 pyc）
- 台账同时保存 `traceback` 字段与控制台日志 `evidence/stages/03-bytecode.log`

审计据此把 `fdpkg/__pycache__/broken.cpython-312.pyc` 判为 `bytecode-not-generated`，并在 `evidence/audit/audit-report.md` 的“生成失败的具体阶段（保留）”小节给出解释链。`run_demo.sh` 还把“失败集合必须恰好等于 `{fdpkg/broken.py}`”作为门禁：夹具若意外产生更多/更少失败，阶段脚本退出码 2，流水线中止。

**为什么“未生成结果仍可解释”**：`broken.py` 是 wheel 原始成员，复制阶段与 RECORD 均正常（第 4 节）；失败严格发生在其后的本地编译阶段，原因是源内容本身的语法错误（受控植入），与安装器复制完整性、RECORD 哈希、磁盘权限均无关。现场目录因此呈现“源文件齐全、3 个 pyc 齐全、独缺 broken pyc”的不完整形态——这正是本报告要调查的状态。

## 7. 真实 pip 对照：另一种 installer 记录哲学

`scripts/05_pip_crosscheck.sh` 用机器上的真实 pip（miniconda Python 3.11.15 + pip 26.0.1）把同一 wheel 装入独立临时目标 `…/wf-demo-K7sSJb/pip-site-py311`（pip 退出码 0，日志 `evidence/stages/05-pip-crosscheck.log`）：

- pip 同样只生成 3 个 `.cpython-311.pyc`，**`broken` 无 pyc**（`evidence/bytecode/pip311-pyc-listing.txt`）；编译失败被 `compileall` 吸收为返回值，pip 不中止安装（日志仅 `Successfully installed forensicdemo-1.0.0`）——若没有独立阶段台账，失败只会表现为“少一个 pyc”。
- pip 重写的安装后 RECORD（`evidence/records/pip311-installed-RECORD.csv`）除原始 7 个成员行（哈希不变）外，还包含：
  - 3 行本地字节码 `fdpkg/__pycache__/{__init__,alpha,beta}.cpython-311.pyc,,`（**哈希/大小留空**）；
  - pip 自生成元数据 `INSTALLER`、`REQUESTED`（0 字节）、`direct_url.json`（记录本地 wheel 的 file URL）及自引用 `RECORD,,`。
- 机制（pip 源码 `pip/_internal/operations/install/wheel.py`）：编译成功后 `record_installed(pyc_path, pyc_path)`；`get_csv_rows_for_installed` 先保留旧 RECORD 行，再追加 `generated`（重算哈希），最后把 `installed` 中未被旧行消费的键（即 pyc）以 `(path, "", "")` 追加。

对比结论：**`installer` 库（本仓库）的安装后 RECORD 只记录复制/脚本产物，字节码需另查文件系统；pip 的安装后 RECORD 会把成功的 pyc 以空哈希行登记进来**。无论哪种记录风格，“原件复制 vs 本地产生”的判定都应回到“该行/对象能否在 wheel 原始 RECORD 与 zip 成员中定位输入”，而我们的双记录分离审计对两者都适用（pip 目录的原始 RECORD 仍是同一份 wheel 内清单）。

## 8. 从指定文件反向定位输入

审计提供 `locate`（从安装目录指定文件反查）与 `trace`（从 wheel 成员正查），本次链路文本保存在 `evidence/reverse-lookup/`：

- `locate-alpha-source.txt`：`site/fdpkg/alpha.py` → 安装后 RECORD 行（hash/size）→ 磁盘三方核对全 True → 原始 RECORD 同行 → wheel 成员 `fdpkg/alpha.py`（sha `007c37f7…`）→ 派生 pyc 存在。
- `locate-alpha-pyc.txt`：`__pycache__/alpha.cpython-312.pyc` → 派生源 `fdpkg/alpha.py` → 阶段台账 ok + 重编译一致=True → 两条 RECORD 与 wheel 输入链。
- `locate-init-pyc.txt`、`locate-seed-data.txt`：覆盖 `__init__` 字节码与非 Python 数据文件。
- `locate-broken-source.txt`：`broken.py` 复制链完整，并附“期望 pyc 缺失 + 失败阶段/SyntaxError 坐标”。
- `trace-broken-member.txt`：从 wheel 成员 `fdpkg/broken.py` 正向走到落盘字节（与 wheel 一致）再到缺失的 pyc 与失败阶段。

示例输出（`locate` 对 pyc 的关键链路）：

```text
反向定位（从安装目录指定文件出发）: .../site/fdpkg/__pycache__/alpha.cpython-312.pyc
  [本地产生对象] 字节码 -> 派生源文件: fdpkg/alpha.py
  [字节码阶段] status=ok; pyc sha256=8a0b7410162c...
  [离线字节核对] 重编译整文件一致=True；代码对象一致=True
  [安装后 RECORD] 行: fdpkg/alpha.py, hash=sha256=AHw399A0Tr0A7oSaJ... , size=306
    磁盘字节核对: 安装后RECORD hash=True / 原始RECORD hash=True / wheel成员字节一致=True
  [原始 RECORD] 行: fdpkg/alpha.py, ...
  [wheel 指定输入] 成员 `fdpkg/alpha.py`: size=306 sha256=007c37f7... -> 解压复制到安装根同相对路径
  [本地字节码] 期望产物存在: fdpkg/__pycache__/alpha.cpython-312.pyc
```

## 9. 交付物清单

**脚本（`wheel-forensics/scripts/`，均带 argparse 与 docstring，可独立运行）**

- `wf_lib.py` — 共享库：路径、PEP 376 RECORD 解析（复用 `installer.records`）、RECORD 哈希字段、pyc 16 字节头解析、JSON 写出。
- `01_build_fixture_wheel.py` — 生成最小包源码（含受控语法错误模块）、计算原始 RECORD、确定性打包 wheel。
- `02_install_with_installer.py` — 用本仓库 `installer` 1.1.0 安装到临时根；`RecordingDestination` 逐对象记录复制台账；安装前校验原始 RECORD；有意关闭库内字节码。
- `03_bytecode_stage.py` — 独立字节码阶段：逐模块编译、失败坐标化记账、导出递归 `dis`、复制 pyc、双重重编译比对；受控失败门禁。
- `04_forensic_audit.py` — 审计核心：双 RECORD 分离落证、全量清单、三类分类、三方字节核对、pyc 离线四重校验、两记录对账、`audit`/`locate`/`trace` 三个子命令。
- `05_pip_crosscheck.sh` — 可选 pip/Python 3.11 真实安装对照。
- `run_demo.sh` — 端到端编排与证据归集。

**证据（`wheel-forensics/evidence/`）**

- `wheel/forensicdemo-1.0.0-py3-none-any.whl` — 原件副本（可直接用于复核）。
- `records/wheel-RECORD.original.csv`（+ `.sha256`）— 原始 RECORD，逐字节提取。
- `records/installed-RECORD.postinstall.csv`（+ `.sha256`）— 安装后 RECORD，原样复制。
- `records/record-reconciliation.tsv` — 两份记录逐路径对账（不改动原文件）。
- `records/pip311-installed-RECORD.csv`、`pip311-RECORD-pyc-rows.txt` — pip 对照记录。
- `stages/stage-copy.json` — 复制阶段 8 条对象台账（来源成员→落盘路径→重算哈希）。
- `stages/stage-bytecode.json` — 字节码阶段台账（含 3 成功核对与 1 失败的完整 SyntaxError/traceback）。
- `stages/01-build.log`…`05-pip-crosscheck.log`、`05-pip-files.txt` — 全流程控制台日志与 pip 文件清单。
- `manifest/postinstall-inventory.jsonl` — 安装根全量对象清单（路径/大小/sha256/mtime）。
- `manifest/classification.tsv` — 分类与核对总表。
- `audit/audit-report.json`（机读全量）、`audit/audit-report.md`（明细报告）。
- `bytecode/*.cpython-312.pyc`、`bytecode/dis/*.dis.txt`、`bytecode/recheck/*.recheck.pyc`、`bytecode/pyc-verification.tsv`、`bytecode/pip311-pyc/`、`bytecode/pip311-pyc-listing.txt`。
- `reverse-lookup/*.txt` 与 `*.console.txt` — 6 条反向/正向定位链路（5 个 `locate` + 1 个 `trace`，各含控制台回显）。
- `run-meta.json` — 本次运行的解释器、临时根、wheel 指纹与时间。

## 10. 局限与复核提示

- 本报告是**受控自建演练**：失败由夹具中的语法错误精确植入，用于验证取证方法论与脚本；真实案件中失败原因可能是权限、磁盘、解释器版本或 `compileall` 策略，脚本的阶段台账结构同样适用。
- 活动安装树位于 `$TMPDIR`（本次 `/tmp/claude-501/wf-demo-K7sSJb`，macOS 上 `/tmp` 指向 `/private/tmp`），可能被系统清理；**持久证据已全部复制到 `wheel-forensics/evidence/`**，其中 wheel、两份 RECORD、台账、清单、pyc/dis 均在工作区内。
- 重跑 `run_demo.sh` 会生成新的随机临时根：wheel 内容、所有源文件 sha256、两份 RECORD 的行内容与文件 sha 保持稳定（确定性构建 + 确定性排序）；但 `.pyc` 因内嵌随机根的绝对 `co_filename` 而哈希变化，`evidence/` 中的 pyc sha 与临时路径以当次 `run-meta.json`/`audit-report.md` 为准。
- 手工快速复核示例（离线）：

```bash
EV=wheel-forensics/evidence
shasum -a 256 "$EV/wheel/forensicdemo-1.0.0-py3-none-any.whl"   # e9ff0989…
unzip -p "$EV/wheel/forensicdemo-1.0.0-py3-none-any.whl" \
  forensicdemo-1.0.0.dist-info/RECORD | diff - "$EV/records/wheel-RECORD.original.csv"
python - <<'PY'
import marshal, pathlib, importlib.util
p = pathlib.Path("wheel-forensics/evidence/bytecode/fdpkg__alpha.pyc")
print(importlib.util.MAGIC_NUMBER.hex(), p.read_bytes()[:4].hex())
code = marshal.loads(p.read_bytes()[16:])
print(code.co_name, code.co_filename)
PY
```

- 沙箱说明：本次所有安装与编译均在本机 `$TMPDIR` 与工作区内完成，未使用网络；pip 对照使用 `--no-index --no-cache-dir` 仅安装本地 wheel。
