# 修复步骤谱系调查（cibuildwheel 真实阶段）

本仓库根目录新增的 `repair-lineage-investigation/` 是针对任务
「依赖包构建后的修复步骤（repair）与最终发布物内容身份」的**可复验数字取证调查**。

- 调查手册（中文，含真实阶段源码锚点、证据地图、值班追查步骤）：
  `repair-lineage-investigation/README.md`
- 一键复现（纯本地合成制品 + 只记录动作的修复替身，无需网络）：
  `bash repair-lineage-investigation/reproduce.sh`
- 最新值班报告：`repair-lineage-investigation/archive/reports/duty-report.md`
- 17 项机器校验：`cd repair-lineage-investigation && ../.venv/bin/python -m cibw_forensics.verify`

核心结论：`case-rename` 中 `depfix-1.4.2-cp312-cp312-manylinux_2_17_x86_64.whl`
（SHA-256 `0660dd40…`）经调用记录、修复摘要与真实 `move_file` 搬移台账绑定到
构建原始 wheel（`a11818e9…`），是唯一正式发布祖先；`case-candidates` 中**同名**候选
（SHA-256 `3ef2f048…`）与另外两份候选留在 `repaired_wheel/`，因多候选守卫
`RepairStepProducedMultipleWheelsError` 中止而未发布，属待复核材料。
