# Mach-O 坐标只读诊断报告

- 生成时间(UTC): 2026-12-02T16:56:15Z
- Ruby: 4.0.7；ruby-macho: 7.0.0（直接 `require` 仓库 `lib/macho`，未使用 gem 缓存）
- 仓库 HEAD: `a6cbe5d4ca981502adedc2a371afa5440a970c53`
- 诊断脚本: `diagnostics/macho_coordinate_audit.rb`；机读台账: `diagnostics/out/audit-ledger.json`
- 性质: 只读。未修改任何仓库夹具或系统制品；合成物仅写入 `diagnostics/out/synth/`。

## 0. 结论与写入规则

归档工具从 Mach-O 容器里读出的是**文件坐标**（fat 切片 `offset`、fileset 条目 `fileoff`、段 `fileoff`），
而另一端常把同一个整数当作**运行时虚拟地址**（`vmaddr`）使用。ruby-macho 的实际读取证明这是三套不同的坐标框架：

| 坐标框架 | ruby-macho 字段 | 能支持的定位 | 不能支持 |
| --- | --- | --- | --- |
| 容器绝对文件偏移 CFO | `FatArch#offset`；`FilesetEntryCommand#fileoff`；`SegmentCommand#fileoff`（外层） | 在**当前这个容器文件**里直接 seek 到字节，可复核 magic/内容 | 不表示加载地址；换一个容器/切片即失效 |
| 切片内文件偏移 SFO | 切片 Mach-O 的 `SegmentCommand#fileoff` | 在抽出的切片 blob 内定位字节；fat/fileset 中需再加切片基址 | 离开切片 blob 没有意义 |
| 段虚拟地址 VA | `SegmentCommand#vmaddr` + 偏移；`FilesetEntryCommand#vmaddr` | 按区间 `seg.fileoff + (va - seg.vmaddr)` 映射到文件字节，**仅当** `va - vmaddr < filesize` | `[vmaddr+filesize, vmaddr+vmsize)` 是零填充；VA 本身不能证明采集机加载过该制品（还需加载基址/slide/启动链证据） |

本报告的台账纪律：只有经区间重算落到**当前可读文件范围**且原始字节读取成功的记录，才写 `writable_byte_position`；
VA 落在零填充/未映射区、偏移超出当前文件、或记录引用的外部容器不在手边的，一律记 `null` 与 verdict，不伪造字节位置。

## 1.  ruby-macho 实际读取到的对象

| 对象 | 角色 | 大小 | SHA-256(前16) |
| --- | --- | --- | --- |
| `test/bin/fat-i386-x86_64/libhello.dylib` | repo fat/universal dylib (exhibit A + collision) | 24752 (0x60b0) | `793b86b000719a51` |
| `test/bin/fat-i386-x86_64/hello.bin` | repo fat/universal executable | 24816 (0x60f0) | `f0fb05cdbb5bbce2` |
| `test/bin/x86_64/hello.bin` | repo thin x86_64 executable (exhibit B) | 8432 (0x20f0) | `b8ce97f316a614eb` |
| `test/bin/x86_64/libhello.dylib` | repo thin x86_64 dylib | 8368 (0x20b0) | `ab4e3702ba087f6c` |
| `/System/Library/KernelCollections/BootKernelExtensions.kc` | real system MH_FILESET kernel collection (external container) | 67551232 (0x406c000) | `8e5c90c342b9bfb2` |
| `diagnostics/out/synth/synth-fileset.bin` | synthetic MH_FILESET built by this audit | 12528 (0x30f0) | `3ba6075a63f38e5b` |
| `diagnostics/out/synth/archive-bundle/archive-records.json` | synthetic archive records JSON | 1444 (0x5a4) | `12cfafc6a67519d0` |
| `diagnostics/out/synth/archive-bundle/entries/com.apple.nke.applicationfirewall.macho` | stand-in extracted entry blob (copy of repo hello.bin) | 8432 (0x20f0) | `b8ce97f316a614eb` |

### 1.1 fat 容器（`test/bin/fat-i386-x86_64/libhello.dylib`）

ruby-macho `MachO::FatFile` 读到 fat magic `0xcafebabe`、`nfat_arch=2`；
`fat_archs` 与 `machos` 按序一一对应（ruby-macho 用 `@raw_data[arch.offset, arch.size]` 构造切片）：

| # | CPU | offset（容器基址） | size | align | 该偏移处原始 magic |
| --- | --- | --- | --- | --- | --- |
| 0 | 7 | `4096` = `0x1000` | `8356` = `0x20a4` | 2^12 | `cefaedfe` MH_MAGIC (Mach-O 32-bit) |
| 1 | 16777223 | `16384` = `0x4000` | `8368` = `0x20b0` | 2^12 | `cffaedfe` MH_MAGIC_64 (Mach-O 64-bit) |

两个切片基址 `0x1000` 与 `0x4000` 都**非零**：fat 头+arch 表只占文件开头 48 = `0x30` 字节（`FatHeader` 8 + 2×`FatArch` 20），
链接器按 `align=12`（4096）把每个切片对齐到页边界，中间是填充。`lipo -detailed_info` 独立给出同样的 4096/8356 与 16384/8368（见第 7 节交叉验证）。

另一个 fat 夹具 `fat-i386-x86_64/hello.bin` 的 x86_64 切片 `[0x4000, 0x60f0)` 与独立薄文件 `test/bin/x86_64/hello.bin` **逐字节相同**（台账 `EXH-A-fat-hello-slice-identity` = true），证明 fat offset 确实是切片在容器中的真实起点。
注意：`fat-i386-x86_64/libhello.dylib` 的两个切片与 `test/bin/{i386,x86_64}/libhello.dylib` 几何一致但头里 `sizeofcmds`/安装名等元数据不同（不同构建），所以下文对 dylib 一律用计算出的偏移直接读字节取证，不假设整文件相同。

### 1.2 真实 fileset 容器（外部系统制品，只读）

`/System/Library/KernelCollections/BootKernelExtensions.kc`（`file` 也识别为 Mach-O；ruby-macho 判定 `filetype=fileset` = `MH_FILESET=0xc`）：

- 容器大小 67551232 = `0x406c000`；load commands 831，其中 `LC_FILESET_ENTRY` **204** 条、外层 `LC_SEGMENT_64` 621 条。
- 区间核验：204/204 条 `fileoff` 落在容器范围内；204/204 条的 `fileoff` 与某个外层 segment 的 `fileoff` 完全相等；204/204 条在 `fileoff` 处读到 `cf fa ed fe`（MH_MAGIC_64）。
- 这正是仓库 `test/test_kc.rb` 针对的对象：`FilesetEntryCommand#segment` 靠 `cmd.fileoff == segment.fileoff` 回连外层段。
- 嵌套坐标注意：`com.apple.kernel` 条目（`fileoff=0xe8000`）处的内层 Mach-O 自身段命令的 `fileoff` 仍是 **KC 容器级偏移**（如 `__TEXT fileoff=0xe8000`、`__DATA_CONST fileoff=0x10000`），不是相对条目头的 0；fileset 内层坐标的作用域必须逐容器确认，不能套用“切片内 fileoff 从 0 开始”的假设。

## 2. 必需证据 A：非零切片基址

取 `test/bin/fat-i386-x86_64/libhello.dylib` 的 i386 切片：ruby-macho 读出 `fat_arch[0].offset = 4096 = 0x1000`（非零），区间 `[0x1000, 0x1000+0x20a4) = [0x1000, 0x30a4)`。独立原始读取在 `test/bin/fat-i386-x86_64/libhello.dylib:0x1000` 得到：

```
xxd -s 0x1000 -l 16 test/bin/fat-i386-x86_64/libhello.dylib
00001000: cefa edfe 0700 0000 0300 0000 0600 0000
           ^^^ MH_MAGIC(32) LE   ^^^ cputype=7(i386) ^^^ subtype=3 ^^^ filetype=6(MH_DYLIB)
```

可复核字节位置：`test/bin/fat-i386-x86_64/libhello.dylib:0x1000`（台账 `EXH-A-fat-slice-0`，verdict=`file_backed`）。x86_64 切片基址 `0x4000` 同理，该处为 `cf fa ed fe 07 00 00 01 ...`（cputype `0x01000007`）。

## 3. 必需证据 B：文件区间短于虚拟区间的 segment

取薄文件 `test/bin/x86_64/hello.bin`（与 fat 中 x86_64 切片逐字节相同）的 `__LINKEDIT` 段，ruby-macho 读到：

| 字段 | 值 | 区间 |
| --- | --- | --- |
| `vmaddr` / `vmsize` | `0x100002000` / `0x1000` (4096) | VM `[0x100002000, 0x100003000)`，长 0x1000 |
| `fileoff` / `filesize` | `0x2000` / `0xf0` (240) | 文件 `[0x2000, 0x20f0)`，长 0xf0 |

文件区间比虚拟区间短 **0xf10 = 3856 字节**；且 `fileoff+filesize = 0x20f0` 正好等于文件大小 `0x20f0`（EOF）。多出的 VM 尾部由加载器零填充，文件里没有对应字节。独立按区间重算的探针：

| 探针 VA | 区间重算 verdict | 解析出的切片文件偏移 | 原始字节(hex) | 可写位置 |
| --- | --- | --- | --- | --- |
| `0x100002000` LINKEDIT base VA | `file_backed`（__LINKEDIT） | 0x2000 | `1122105100000000114064796c645f73` | `test/bin/x86_64/hello.bin:0x2000` |
| `0x1000020ef` last file-backed VA | `file_backed`（__LINKEDIT） | 0x20ef | `00` | `test/bin/x86_64/hello.bin:0x20ef` |
| `0x1000020f0` first zero-fill VA (vmaddr+filesize) | `zero_fill_only`（__LINKEDIT） | — | `—（无文件字节）` | `—` |
| `0x100002fff` last VM byte of LINKEDIT | `zero_fill_only`（__LINKEDIT） | — | `—（无文件字节）` | `—` |
| `0x1000` scalar 0x1000 as VA (hits __PAGEZERO) | `zero_fill_only`（__PAGEZERO） | — | `—（无文件字节）` | `—` |

其中 VA `0x1000020f0`（= VM 基址+filesize，文件支撑区的第一处越界）与 `0x100002fff`（段内最后一个 VM 字节）都判为 `zero_fill_only`：**有地址、无文件字节**。
同文件的 `__PAGEZERO` 更极端：`vmaddr=0x0 vmsize=0x100000000 filesize=0`，VA `0x1000` 落在其中，同样无任何文件字节。

## 4. 必需证据 C：需回到外部容器复核的 fileset 条目

合成归档记录 `ARCH-SYN-002`（写入 `diagnostics/out/synth/archive-bundle/archive-records.json`）模拟归档工具产物：一条 fileset 条目记录了 `entry_id="com.apple.nke.applicationfirewall"`、`vmaddr=0xffffff8001464000`、`fileoff=0x1364000`，但归档包当前只有记录和一个**抽取切片替身**（`entries/com.apple.nke.applicationfirewall.macho`，= 仓库 `x86_64/hello.bin`，8432 字节）。

只在当前归档包内按区间重算：`fileoff=0x1364000` 远大于抽取 blob 大小 `0x20f0`，`resolve_container_offset` 判 `out_of_range` → 台账 `ARCH-SYN-002-bundle-only` 的 `writable_byte_position=null`、verdict=`needs_external_container`。**此时不能把 `0x1364000` 写成任何可复核字节位置。**


回到外部容器 `/System/Library/KernelCollections/BootKernelExtensions.kc` 用 ruby-macho 重新读取 `LC_FILESET_ENTRY`（不轻信记录）：

- ruby-macho 读到同名条目：`vmaddr=0xffffff8001464000`、`fileoff=0x1364000`，与合成记录**完全一致**（`record_matches_ruby_macho_re_read=true`）。
- 区间核验：`0x1364000 < 容器大小 0x406c000`；原始读取 `/System/Library/KernelCollections/BootKernelExtensions.kc:0x1364000` 16 字节为 `cffaedfe07000001030000000b000000`（MH_MAGIC_64，cputype=x86_64，filetype=11）。
- 正确的 VM→文件桥：外层 segment 区间重算 `vmaddr=0xffffff8001464000` 命中 `__REGION0`，`fileoff=0x1364000` + delta `0` → 容器偏移 `0x1364000`，与条目 `fileoff` 重合。
- 误读演示：把条目 `fileoff` 的数值 `0x1364000` 直接当 VA 在外层段区间里查 → `unmapped`；在该条目自身内层 Mach-O 段里查 → `unmapped`（内层头 `filetype=kext_bundle`）。即同一个 `0x1364000`，作为文件偏移能在外部容器找到 Mach-O 头，作为运行时地址却没有任何映射字节。

复核后台账才写入可复核位置 `/System/Library/KernelCollections/BootKernelExtensions.kc:0x1364000`（verdict=`external_container_verified_file_backed`），并注明证据来自外部容器而非当前归档包。

## 5. 同一数值在两种坐标下属于不同位置（核心反例）

取标量 **`0x1000`**，对象仍是 `test/bin/fat-i386-x86_64/libhello.dylib`（文件大小 `24752 = 0x60b0`）：

| 解释方式 | 区间重算结果 | 落到的文件位置 | 该处前 32 字节(hex) |
| --- | --- | --- | --- |
| X. 容器绝对偏移（fat 切片基址坐标） | `in_range`：落在 i386 切片 `[0x1000,0x30a4)` 基址 | `test/bin/fat-i386-x86_64/libhello.dylib:0x1000` | `cefaedfe0700000003000000060000000d000000d40300008500100001000000` |
| Y. x86_64 切片内的 VA（`__DATA` vmaddr=0x1000） | `file_backed`：`__DATA` delta=0 → SFO `0x1000` + fat 基址 `0x4000` | `test/bin/fat-i386-x86_64/libhello.dylib:0x5000` | `00000000000000000000000000000000780f0000000000000000000000000000` |
| Z. i386 切片内的 VA（`__DATA` vmaddr=0x1000） | `file_backed`：SFO `0x1000` + fat 基址 `0x1000` | `test/bin/fat-i386-x86_64/libhello.dylib:0x2000` | `0000000000000000940f00000000000000000000000000000000000000000000` |

X 与 Y 指向 **不同文件偏移 `0x1000` vs `0x5000`**，字节也不同（`bytes_differ=true`）：`0x1000` 是 i386 切片的 Mach-O 头（`ce fa ed fe`），而 `0x5000` 是 x86_64 切片 `__DATA` 段起点（全零 + 指针 `78 0f 00 00...`）。

**危险的巧合**：在 i386 版 `hello.bin`（可执行文件）里，`__TEXT` 的 `vmaddr=0x1000`、`fileoff=0x0`，加上 fat 切片基址恰好也是 `0x1000`，于是 VA `0x1000` 与容器偏移 `0x1000` 会落到同一个字节（切片头）。归档/解析链路若只在 i386 样本上“验证通过”，就会把坐标约定的巧合当成通用规则；换到 x86_64 切片（VA 基址是 `0x100000000` 量级）或 fileset（`0xffffff80...` 内核地址）立刻错位。

正向锚点：x86_64 dylib 的 `__cstring` 里 `"Hello, World!\n"` 在薄文件 `test/bin/x86_64/libhello.dylib:0xf82`（15 字节，otool 显示 sectname `__cstring` addr=0xf82 offset=3970）；经 x86_64 fat 基址 `0x4000` 加到容器 `0x4f82`，原始读取得到 `"Hello, World!\n\x00"`，与源码 `test/src/libhello.c` 一致。

## 6. 合成 fileset 端到端对照（ruby-macho 真读）

脚本用标准 `mach_header_64` + `LC_FILESET_ENTRY`（cmd 字 `0x80000035`，与真机 KC 一致）手工合成 `diagnostics/out/synth/synth-fileset.bin`（12528 字节）：外层 `MH_FILESET` 头 + 一条条目（`entry_id=com.example.SynthEntry`、`vmaddr=0x100000000`、`fileoff=0x1000`），并在 `0x1000`（非零对齐基址）嵌入仓库静态对象 `test/bin/x86_64/hello.bin`。

- ruby-macho `MachO.open` 真读结果：filetype=`fileset`，fileset 条目数=1，entry `com.example.SynthEntry` vmaddr=`0x100000000` fileoff=`0x1000` —— 与构造一致。
- 容器偏移坐标：`fileoff=0x1000` 在容器范围内，该处 magic=`cffaedfe`，嵌入切片与仓库 `hello.bin` **逐字节相同**（true）。
- 合法 VA 坐标：条目 `vmaddr=0x100000000` 经内嵌镜像 `__TEXT`（vmaddr `0x100000000`、fileoff 0、filesize 0x1000）重算 → SFO 0 → 容器位置 `diagnostics/out/synth/synth-fileset.bin:0x1000`，与 `fileoff` 指向同一头。
- 误读坐标：把 `fileoff` 的数值 `0x1000` 当 VA 喂给内嵌镜像 → `zero_fill_only`（命中 `__PAGEZERO`，filesize=0），**有地址无字节**。

## 7. 独立重算与交叉验证

区间重算器 `resolve_va` / `resolve_container_offset` 只使用段/arch 的数值字段做开闭区间判断，字节取证全部走独立 `File.open`+`seek`+`read`，没有调用 ruby-macho 的 `SegmentCommand` 映射或 `FilesetEntryCommand#segment`。

| 交叉检查 | 结果 | 说明 |
| --- | --- | --- |
| otool reports x86_64 hello __LINKEDIT fileoff 8192 / filesize 240 | ✅ 一致 | otool -l thin x86_64/hello.bin |
| otool reports x86_64 hello __LINKEDIT vmaddr 0x100002000 | ✅ 一致 | otool -l thin x86_64/hello.bin |
| lipo reports fat libhello i386 offset 4096 size 8356 | ✅ 一致 | lipo -detailed_info fat-i386-x86_64/libhello.dylib |
| lipo reports fat libhello x86_64 offset 16384 size 8368 | ✅ 一致 | lipo -detailed_info fat-i386-x86_64/libhello.dylib |

完整 `otool -l` / `lipo -detailed_info` 输出保存在 `diagnostics/out/otool-crosscheck.txt`。
所有记录、区间结果、字节 hex 与 SHA-256 见机读台账 `diagnostics/out/audit-ledger.json`。

## 8. 给另一端的坐标处置建议

- 归档记录应同时携带**坐标框架标签**：`container_file_offset`（相对哪个容器文件、容器 SHA-256/大小）、`slice_file_offset`（相对哪个切片）、`vmaddr`（属于哪个镜像/加载上下文），三者不得互换。
- 只有 `frame=container_file_offset` 且 `offset < 容器大小`（或经 `fat_arch.offset`/`entry.fileoff` + 段区间链式映射后落在当前文件范围）的记录，才输出字节偏移与 hex 证据。
- VA 解析必须过段区间：`file_backed` 才给文件位置；`zero_fill_only`/`unmapped` 明确标注“地址存在但文件无字节”，不得用相邻偏移或 `fileoff` 数值兜底。
- fileset 条目是**二级坐标**：`entry.fileoff` 只在外部容器内有效；归档包若未保留外层容器，该条目标记 `needs_external_container`，回容器复核 magic/范围/段映射后再落位。
- 静态文件里的 `vmaddr` 是链接期地址；采集机是否真的加载过该制品、加载基址/slide 是多少，属于运行时证据（dyld/内核日志、内存镜像、代码签名与加载记录），本诊断不做也无法由静态坐标证明。

## 9. 复现

```sh
cd <repo-root>
ruby diagnostics/macho_coordinate_audit.rb
# 可选：AUDIT_OUT=/tmp/audit KC_PATH=/path/to/fileset ruby diagnostics/macho_coordinate_audit.rb
```

脚本仅读取仓库 `test/bin/**` 与 `KC_PATH`（默认系统 KC），只在 `AUDIT_OUT`（默认 `diagnostics/out/`）下写报告、台账与合成物。