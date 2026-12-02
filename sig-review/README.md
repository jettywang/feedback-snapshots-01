# sig-review — Mach-O 签名目录覆盖与重审范围预判

本目录是任务的完整工作区。**先读 [`REPORT.md`](REPORT.md)**：按架构给出
“哪些正式签名需要重审、哪些无需重审、哪些因材料不足无法判断”的结论，
所有偏移/哈希/命令输出均有证据文件对应。

## 一句话结论

- 场景 A（通用文件只改切片布局、切片内容不变）：arm64 与 x86_64 的签名
  目录覆盖区间均不受影响、独立复算与 Apple `codesign --arch` 均通过 →
  两份架构签名无需因布局重审；外层整文件哈希/清单需更新。
- 场景 B（通用文件中 arm64 的 `LC_RPATH` 加载记录被改 3 字节）：仅 arm64
  CodeDirectory 第 0 页失配、`codesign --arch arm64` 判该架构无效 →
  arm64 正式签名必须重审；x86_64 切片逐字节不变、验证通过，保留原证据。
- 普通 thin arm64 的同类加载记录修改：该唯一架构签名必须重审。
- 所有签名均为本地临时 ad-hoc 样本（仓库 `AdhocSigner` 生成），
  不背书任何发布；真实正式签名/公证/外层清单相关判断材料不足。

## 复现

```bash
./scripts/run_all.sh        # 编译合成样本 -> ruby-macho 签名/改写 -> 独立核对 -> 取证
```

分步脚本：

- `scripts/01_build_samples.sh` — clang 合成 arm64/x86_64 thin 与 lipo fat（不执行产物）
- `scripts/02_make_artifacts.rb` — 用仓库 ruby-macho 生成原始签名件与两种修改件
- `scripts/03_verify_independent.py` — 纯 stdlib 独立解析 fat/Mach-O/CodeDirectory 并重算页哈希
- `scripts/04_byte_checks.sh` — `dd`/`cmp`/`shasum`/`otool`/`lipo`/`codesign` 取证
- `scripts/05_arch_codesign.sh` — 按架构的 Apple codesign 静态验证

## 制品（原始/修改各一份，哈希见 `evidence/MANIFEST_artifacts.sha256`）

- `artifacts/thin-arm64/original|modified/`
- `artifacts/fat-layout/original|modified/`（场景 A：仅布局）
- `artifacts/fat-loadmod/original|modified/`（场景 B：arm64 加载记录）

## 证据

`evidence/verification.json`（机器可读结论）、`evidence/*_stdout.txt`、
`evidence/byte_checks.txt`、`evidence/codesign_checks.txt`、
`evidence/codesign_arch_checks.txt`、`evidence/slices/`（dd 抽片）。
