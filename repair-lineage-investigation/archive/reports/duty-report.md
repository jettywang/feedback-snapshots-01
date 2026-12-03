# cibuildwheel 修复阶段谱系调查 · 值班报告

- 归档目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261204-0000/jobs/58404/workspace/repair-lineage-investigation/archive`
- 生成时间(UTC)：2026-12-03T18:35:51.565Z
- 源码锚点：27/27 命中冻结的 cibuildwheel 4.3.5 源码
- 机器校验：全部通过 ✅（17 项）

## 一、裁决结论（先看这里）

1. **真正发布的对象**在 `case-rename`：`cases/case-rename/wheelhouse/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl`
   - 发布物 SHA-256：`0660dd40d6e456ff51adfd8da17ea4016ce926445b92806c50767484c36ce736`
   - 它的修复前祖先（实际交给修复替身的内容）：`cases/case-rename/pipeline/cp312-cp312-linux_x86_64/built_wheel/depfix-1.4.2-cp312-cp312-linux_x86_64.whl`
     - 祖先 SHA-256：`a11818e9ca8b56a45fb24651a11b08b148c18994145238f82e162fe8b3bdaf0e`
   - 最终搬移证据：`move-case-rename-001`（`moves/case-rename.moves.jsonl`，由 cibuildwheel `util.file.move_file` 执行，字节不变）
   - 谱系链完整：`True`
2. **只留下候选就结束**的过程在 `case-candidates`：修复替身产出 3 份候选后，多候选守卫 `RepairStepProducedMultipleWheelsError` 触发，**没有任何搬移、`wheelhouse/` 无发布物**。
3. **同名陷阱**：候选案暂存处有一份与正式发布物**同名**的 `depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl`
   - 候选 SHA-256：`3ef2f04860ac37e2542df21f25508c4b2774781cfb9b71902e33b2156ba628bd`（路径 `cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/repaired_wheel/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl`）
   - 正式发布 SHA-256：`0660dd40d6e456ff51adfd8da17ea4016ce926445b92806c50767484c36ce736`（路径 `cases/case-rename/wheelhouse/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl`）
   - 两者文件名相同但内容摘要不同；**不得按文件名把候选当作已发布 wheel**。该候选仍属待复核材料。

> 归因规则：以「调用记录里实际 `{wheel}` 输入的摘要 → 修复动作产出摘要 → 最终 move 台账的源/目标摘要」三段证据串联；文件名只用于定位，不用于身份认定。

## 二、cibuildwheel 真实阶段与本调查的对应

| cibuildwheel 真实阶段（冻结源码锚点） | 本调查回放 | 落盘证据 |
| --- | --- | --- |
| `before_all`（macos.py:474-481） | 每个场景执行合成 no-op hook 并记录返回码 | `cases/<case>/logs/stages.jsonl` |
| `before_build`（macos.py:526-531） | 合成构建前 hook 记录 | `stages.jsonl` 的 `before_build:*` |
| `Building wheel...`（macos.py:533-604；linux.py:315-383） | `wheel_factory` 生成结构合法的确定性合成 wheel 到 `built_wheel/` | `cases/<case>/pipeline/cp312-cp312-linux_x86_64/built_wheel/*.whl` |
| `Repairing wheel...`（macos.py:611-629；linux.py:392-401） | 以真实占位符契约 `{wheel}`/`{dest_dir}` 调用只记录动作的修复替身 | `calls/<case>.calls.jsonl`（argv、环境、输入摘要、逐动作摘要） |
| glob 选择（macos.py:633-636 取首个；linux.py:405-411 多份即报错） | 改名案唯一候选被选中；候选案 3 份触发 `RepairStepProducedMultipleWheelsError` 中止 | `stages.jsonl` 的 `select:*`、`wheelhouse/release-status.json` |
| `Auditing wheel...`（audit.py:30；macos.py:643） | 合成回放无 audit 配置，显式记录跳过 | `stages.jsonl` 的 `audit` 事件 |
| `Testing wheel...`（macos.py:645-792） | 合成 wheel 不可安装，显式记录跳过 | `stages.jsonl` 的 `test` 事件 |
| 最终搬移 `move_file(repaired_wheel, output_dir/<name>)`（macos.py:797-803；util/file.py:151-176；linux.py:508-517） | 改名案用 cibuildwheel 自带 `move_file` 搬入 `wheelhouse/` 并写搬移台账 | `moves/case-rename.moves.jsonl`、`wheelhouse/RELEASE_MANIFEST.json` |
| 清理 `shutil.rmtree(identifier_tmp_dir)`（macos.py:806） | 取证保留：不删除暂存树，写入 `stage-state.json` 清单与保留说明 | `pipeline/.../stage-state.json` |

完整 27 条源码锚点与行号见 `reports/grounding.json`。

## 三、场景 A：正常改名修复（已发布）

发布物：`cases/case-rename/wheelhouse/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl`

| 谱系跳 | 证据 | 对象 | SHA-256（前 24 位） |
| --- | --- | --- | --- |
| final-move | moves ledger move-case-rename-001 | `cases/case-rename/wheelhouse/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl` | `0660dd40d6e456ff51adfd8d` |
| repair-call | calls log case-rename:repair:001 (rename) | `depfix-1.4.2-cp312-cp312-linux_x86_64.whl` | `a11818e9ca8b56a45fb24651` |
| build-input-preserved | retained built_wheel/ artifact | `cases/case-rename/pipeline/cp312-cp312-linux_x86_64/built_wheel/depfix-1.4.2-cp312-cp312-linux_x86_64.whl` | `a11818e9ca8b56a45fb24651` |

改名关系：`depfix-1.4.2-cp312-cp312-linux_x86_64.whl` → `depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl`（WHEEL `Tag:` 与文件名同步改写，RECORD 重封；修复前后摘要不同，搬移前后摘要相同）。

## 四、场景 B：只留候选即结束（待复核）

- 终止原因：`cibuildwheel.errors.RepairStepProducedMultipleWheelsError`
- 说明：repair step left 3 wheels in cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/repaired_wheel; cibuildwheel refuses to auto-select and aborts before the final move
- `wheelhouse/` 发布 wheel 数：0；搬移记录数：0

留在暂存处 `pipeline/cp312-cp312-linux_x86_64/repaired_wheel/` 的候选与文件：

| 文件 | 角色 | SHA-256（前 24 位） |
| --- | --- | --- |
| `cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/repaired_wheel/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl` | 候选  | `3ef2f04860ac37e2542df21f` |
| `cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/repaired_wheel/depfix-1.4.2-cp312-cp312-manylinux_2_28_x86_64.whl` | 候选  | `fea80abe29be80190f96d00c` |
| `cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/repaired_wheel/depfix-1.4.2-cp312-cp312-musllinux_1_2_x86_64.whl` | 候选  | `284ceabef4a3a062b01ff51a` |
| `cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/repaired_wheel/repair-diagnostics.txt` | 替身诊断/其他文件 | `94f2ab28e5f9c697ac967571` |
| `cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/built_wheel/depfix-1.4.2-cp312-cp312-linux_x86_64.whl` | 实际交给修复的原始 wheel（构建产物） | `a11818e9ca8b56a45fb24651` |

## 五、跨案同名制品对照

| 同名文件 | 所在案/角色 | 路径 | SHA-256 |
| --- | --- | --- | --- |
| `depfix-1.4.2-cp312-cp312-linux_x86_64.whl` | case-candidates · build-staging (built_wheel raw input) | `cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/built_wheel/depfix-1.4.2-cp312-cp312-linux_x86_64.whl` | `a11818e9ca8b56a45fb24651a11b08b148c18994145238f82e162fe8b3bdaf0e` |
| `depfix-1.4.2-cp312-cp312-linux_x86_64.whl` | case-rename · build-staging (built_wheel raw input) | `cases/case-rename/pipeline/cp312-cp312-linux_x86_64/built_wheel/depfix-1.4.2-cp312-cp312-linux_x86_64.whl` | `a11818e9ca8b56a45fb24651a11b08b148c18994145238f82e162fe8b3bdaf0e` |
| `depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl` | case-candidates · repair-staging (repaired_wheel candidate) | `cases/case-candidates/pipeline/cp312-cp312-linux_x86_64/repaired_wheel/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl` | `3ef2f04860ac37e2542df21f25508c4b2774781cfb9b71902e33b2156ba628bd` |
| `depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl` | case-rename · published-output-dir (wheelhouse) | `cases/case-rename/wheelhouse/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl` | `0660dd40d6e456ff51adfd8da17ea4016ce926445b92806c50767484c36ce736` |

结论：同名的 `depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl` 在 A 案是经调用记录、修复产出与搬移台账三重绑定的**正式发布祖先**；在 B 案只是一份**未被拣选的候选**，内容摘要不同，需人工复核后再决定是否发布。

## 六、机器校验结果

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| G1-grounding | PASS | 27/27 anchors found in the pinned cibuildwheel checkout |
| E1-calls-case-rename | PASS | calls=1, outputs=[1] (expected 1) |
| E2-input-case-rename | PASS | call input sha256=['a11818e9ca8b56a45fb24651']; preserved artifact present=True |
| E1-calls-case-candidates | PASS | calls=1, outputs=[3] (expected 3) |
| E2-input-case-candidates | PASS | call input sha256=['a11818e9ca8b56a45fb24651']; preserved artifact present=True |
| A1-rename-chain | PASS | release=cases/case-rename/wheelhouse/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl sha=0660dd40d6e456ff; move=move-case-rename-001; call=case-rename:repair:001; preserved_inputs=['cases/case-rename/pipeline/cp312-cp312-linux_x86_64/built_wheel/depfix-1.4.2-cp312-cp312-linux_x86_64.whl'] |
| A2-rename-move-evidence | PASS | move records=1; mechanism=cibuildwheel.util.file.move_file (cibuildwheel 4.3.5 pinned seed) |
| A3-rename-content-identity | PASS | raw=depfix-1.4.2-cp312-cp312-linux_x86_64.whl sha=a11818e9ca8b56a4; released=depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl sha=0660dd40d6e456ff; rename_only_filename=False |
| B1-candidates-no-release | PASS | release_wheels=0; moves=0; status.released=False; error=cibuildwheel.errors.RepairStepProducedMultipleWheelsError |
| B2-candidates-retained | PASS | candidates=['depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl', 'depfix-1.4.2-cp312-cp312-manylinux_2_28_x86_64.whl', 'depfix-1.4.2-cp312-cp312-musllinux_1_2_x86_64.whl']; other_staging=['repair-diagnostics.txt'] |
| X1-same-name-trap | PASS | depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl appears 2 times with distinct digests; roles=[('case-candidates', 'repair-staging (repaired_wheel candidate)'), ('case-rename', 'published-output-dir (wheelhouse)')] |
| X2-identical-controlled-input | PASS | depfix-1.4.2-cp312-cp312-linux_x86_64.whl collision=True; digests_distinct=False |
| Z1-zip-integrity | PASS | bad=[] |
| Z2-run-manifest | PASS | listed=17; mismatches=[] |
| S1-stage-sequence-case-rename | PASS | stages_seen=['audit', 'before_all', 'before_build', 'build', 'publish-move', 'repair', 'run', 'select', 'test']; missing=[]; terminal_ok=True |
| S1-stage-sequence-case-candidates | PASS | stages_seen=['before_all', 'before_build', 'build', 'repair', 'run', 'select']; missing=[]; terminal_ok=True |
| D1-verdict | PASS | {"released_case": "case-rename", "released_object": {"rel": "cases/case-rename/wheelhouse/depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl", "basename": "depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl", "sha256": "0660dd40d6e456ff51adfd8da17ea4016ce926445b92806c50767484c36ce736", "ancestor_input_rel": "cases/case-rename/pipeline/cp312-cp312-linux_x86_64/built_wheel/depfix-1.4.2-cp312-cp312-linux_x86_64.whl", "ancestor_input_sha256": "a11818e9ca8b56a45fb24651a11b08b148c18994145238f82e162fe8 |

## 七、值班复验命令

```sh
# 一键重建整个归档并重新裁决（在仓库根目录执行；仅用本地合成制品，无需网络）
bash repair-lineage-investigation/reproduce.sh

# 或分步重跑分析与校验（进入调查目录）
cd repair-lineage-investigation
../.venv/bin/python -m cibw_forensics.analyze
../.venv/bin/python -m cibw_forensics.verify

# 人工回查关键证据（JSONL 每行一条调用/搬移记录）
jq -r '[.call_id, .mode, .input.sha256, (.outputs|length)] | @tsv' archive/calls/*.calls.jsonl
jq . archive/moves/case-rename.moves.jsonl
find archive/cases -name '*.whl' -exec shasum -a 256 {} +
```

