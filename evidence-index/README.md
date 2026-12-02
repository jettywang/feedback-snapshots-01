# Mach-O 签名离线证据索引（ruby-macho）

目的：当不同架构（fat/universal 二进制中的切片）对“是否签名”得出**相反结论**时，
提供一份**离线**证据索引，可从通用二进制回查每个切片、以及其代码签名目录（SuperBlob）
在**原文件中的实际字节偏移**，并把每条证据绑定到架构与原文件偏移。

## 核心偏移约定

Mach-O 的 `LC_CODE_SIGNATURE` 是一个 linkedit 数据命令，其 `dataoff` 是**相对切片起点**
的偏移，而不是通用二进制里的绝对偏移。绝对位置为：

```
signature_file_offset = fat_arch.offset + LC_CODE_SIGNATURE.dataoff
```

报告中所有 `file_offset` / `end_file_offset` 都是相对源 fat 文件第 0 字节的**绝对文件偏移**，
因此换切片顺序（改变各 fat_arch.offset）后，仍能按报告偏移读回各自的原字节。

## 部分核对（允许只确认一部分切片）

- 每条切片记录独立处理，绑定 `architecture` + 切片的 `file_offset`/`size`/`slice_sha256`。
- 只有能读到必要资料（完整切片范围、有效 SuperBlob 魔数 `0xfade0cc0`）的切片才标
  `"checked": true`；缺资料的切片标 `"checked": false`、`"conclusion": "indeterminate"`
  并给出 `reason`，**不影响任何其它切片记录**。
- 索引器只手工解析 fat 头 + 架构目录，再对每个切片独立 `MachOFile.new_from_bin`，
  因此单个切片截断/损坏不会让整个文件的索引失败。

## 目录

- `bin/macho_evidence_index.rb` — 生成证据索引（JSON），只读、离线。
- `bin/verify_report.rb` — 按报告记录的偏移回读源文件，复核切片/签名字节哈希。
- `bin/build_samples.sh` — 可复现地构建下面两个常规样本与换序副本。
- `samples/` — 两个普通仓库样本 + 一个物理换序副本。
- `reports/` — 生成的 JSON 报告（正常、换序、缺资料）。

## 两个样本

- `sampleA-fat-opposite.bin`：arm64 切片为 linker adhoc 签名，x86_64 切片完全无签名
  → 同一文件内两个架构得出相反结论。
- `sampleB-fat-bothsigned.bin`：arm64 与 x86_64 均为 adhoc 签名。
- `sampleA-fat-opposite-reorder.bin`：与 A 相同的两个切片，但**物理顺序对调**
  （arm64 在前），fat_arch.offset 不同，用于证明换序后仍可回查原字节。

## 复现

```sh
# 1) 构建样本（需要 clang/lipo/codesign，macOS）
./bin/build_samples.sh

# 2) 生成证据索引（在仓库根目录运行，以加载 ./lib/macho）
ruby -Ilib evidence-index/bin/macho_evidence_index.rb \
  evidence-index/samples/sampleA-fat-opposite.bin \
  evidence-index/samples/sampleB-fat-bothsigned.bin \
  > evidence-index/reports/evidence-report.json

# 3) 离线复核：按报告偏移回读并比对哈希
ruby evidence-index/bin/verify_report.rb evidence-index/reports/evidence-report.json
```

## 报告字段（schema `macho-signature-evidence/v1`）

文件级：`source_path`、`file_size`、整文件 `sha256`、`fat_magic`、声明切片数。
切片级：
- `slice.file_offset/size/align`、`slice.macho_magic_at_offset`、`slice.slice_sha256`
- `checked`、`signed`、`conclusion`（`unsigned` / `adhoc-signed` / `signed` / `indeterminate`）
- 签名存在时 `signature`：`slice_relative_offset`、绝对 `file_offset`/`end_file_offset`、
  `size`、`superblob_magic`、`blob_count`、`codedirectory_flags`、`adhoc`、签名字节 `sha256`
