# Mach-O 修改重审签名预判 — 结论指针

完整报告（含真实偏移、区间、哈希、复现命令与证据索引）：
[`sig-review/REPORT.md`](sig-review/REPORT.md)
机器可读核对结果：[`sig-review/evidence/verification.json`](sig-review/evidence/verification.json)
制品清单：[`sig-review/evidence/MANIFEST_artifacts.sha256`](sig-review/evidence/MANIFEST_artifacts.sha256)

## 判定摘要（本地合成样本 + ruby-macho 写出 + 独立字节核对 + Apple codesign 静态验证）

| 安排 | 改动 | 架构 | 字节/目录证据 | 重审判断 |
|---|---|---|---|---|
| 普通 thin arm64 | 改 `LC_RPATH` 加载记录（3 字节，切片偏移 1072–1074，第 0 页） | arm64 | 原 CD 9/9 通过；改后 slot 0 失配；`codesign --verify` invalid | **该 arm64 正式签名需重审/重签** |
| 通用场景 A | 仅 fat 切片布局：顺序反转、x86_64 `0x1000→0x10000`、重填 padding；切片逐字节不变 | arm64 | 新位置 9/9 通过，CDHash `425d824e…` 不变；`codesign --arch arm64` valid | **无需因布局重审** |
| 通用场景 A | 同上 | x86_64 | 新位置 `[65536,74352)` 3/3 通过，CDHash `59a6c100…` 不变；`codesign --arch x86_64` valid | **无需因布局重审** |
| 通用场景 B | 仅 arm64 的 `LC_RPATH` 改 3 字节（外层偏移 17456–17458），fat 布局不变 | arm64 | CD slot 0 失配；`codesign --arch arm64` 报 `In architecture: arm64` invalid | **arm64 正式签名必须重审/重签** |
| 通用场景 B | 同一文件未改动的另一架构 | x86_64 | 切片 SHA `bf36e045…` 与原片一致、3/3 通过；`codesign --arch x86_64` valid | **x86_64 无需重审，保留原证据** |

外层整文件 SHA 在两次安排中均改变（场景 A `f1ab834a…→6db62220…`；场景 B `f1ab834a…→8d427d60…`）；
场景 A 两片、场景 B 的 x86_64 切片均保持原始字节与原签名目录证据。

## 材料边界

所有签名均为仓库 `AdhocSigner` 生成的**本地临时 ad-hoc 样本**，不背书发布。
真实正式签名/证书链、公证与装订、外层包签名/发布清单不在材料中，
相关“具体正式签名是否需走组织重审/公证重做”的结论见报告第 7 节（材料不足）。
复现：`cd sig-review && ./scripts/run_all.sh`（仅编译与静态分析，不执行 Mach-O 产物）。
