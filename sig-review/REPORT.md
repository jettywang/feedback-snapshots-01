# Mach-O 修改后的签名重审范围预判
## ——沿 ruby-macho 实际写出分析签名目录覆盖区间，并做按架构字节复核

- 日期：2026-12-03
- 分析对象：本仓库（ruby-macho 7.0.0，基线提交 `a6cbe5d`，含任务新增的纯 Ruby 签名器 `lib/macho/code_signing.rb`）
- 方法：本地合成 Mach-O（clang 仅编译/链接，**从不执行产物**）+ 仓库代码静态写出 + 三套独立字节/工具核对
- 重要声明：本报告所有制品内签名均为**本地临时 ad-hoc 样本**（仓库 `MachO::CodeSigning::AdhocSigner` 生成，`flags=0x2 adhoc`，签名槽为无证书的 8 字节占位 BlobWrapper；Apple `codesign -d` 显示 `Signature=adhoc / TeamIdentifier=not set`）。它们只用于把“签名目录覆盖哪些字节”做成可计算、可复核的样本，**不能用来背书任何正式发布签名**。

---

## 1. 结论速览（按架构）

| 轨道 | 改动（经 ruby-macho 落盘） | 外层整文件 SHA-256 变化 | 架构 | 签名目录页复核（独立 Python） | Apple `codesign --verify --arch` | 重审预判 |
|---|---|---|---|---|---|---|
| `thin-arm64` | 改写唯一 arm64 切片的 `LC_RPATH` 加载记录（+3 字节差异） | `05044d11…c5038` → `39ac63bc…0fbcd67` | arm64 | 原目录 9/9 页通过；改后 8/9，**slot 0 失配**（覆盖区间 `[0,33024)`） | 改后 `invalid signature … modified`，exit 1 | **该 arm64 正式签名必须重审/重签** |
| `fat-layout`（场景 A） | 仅重排通用文件切片布局：顺序反转、x86_64 由 `0x1000` 移到 `0x10000`、重填对齐 padding；**两片内容逐字节不变** | `f1ab834a…b835175` → `6db62220…b90fe66b` | arm64 | 新位置下 9/9 页全部通过，CDHash 不变 | `--arch arm64` valid，exit 0；CDHash `425d824e…01008ca` | **Mach-O 层无需重审 arm64 签名** |
| `fat-layout`（场景 A） | 同上 | 同上 | x86_64 | 新位置 `[65536,74352)` 下 3/3 页全部通过，CDHash 不变 | `--arch x86_64` valid，exit 0；CDHash `59a6c100…1cc1aba` | **Mach-O 层无需重审 x86_64 签名** |
| `fat-loadmod`（场景 B） | 只改 arm64 切片的 `LC_RPATH`（同样 +3 字节），fat 头布局不变 | `f1ab834a…b835175` → `8d427d60…29e24a8` | arm64 | 原目录 9/9；改后 8/9，**slot 0 失配** | `--arch arm64` **`invalid signature … In architecture: arm64`**，exit 1 | **arm64 那份正式签名必须重审/重签** |
| `fat-loadmod`（场景 B） | 同一文件中未触碰的另一架构 | 同上（外层已变） | x86_64 | 切片 SHA 与原片完全一致 `bf36e045…f1bff1892`；3/3 页通过 | `--arch x86_64` **valid**，exit 0；CDHash 不变 | **x86_64 签名无需因本次修改重审，原始证据保留** |

一句话回答部署人员：

- **改动落在某架构切片“签名目录覆盖前缀”之内**（本报告两处加载记录修改都落在第 0 页）→ 该架构嵌入的那份正式签名的页哈希必然失配，**需要重审该架构的正式签名并重新签名/走正式审核流程**；其他架构的切片签名不受影响。
- **改动只发生在通用文件容器层**（fat 头 arch 表、切片偏移/对齐/padding/顺序）而切片字节不变 → 每个架构的 CodeDirectory 覆盖的是**切片相对区间**，与切片在外层文件中的位置无关，**两份架构签名在字节覆盖层面都不需要重审**；但外层整包哈希、部署清单/哈希钉以及任何容器级/发布级签名记录必须更新。
- **没有真实正式签名、证书链、公证票据、发布清单或外层签名材料** → 凡涉及“某份具体正式签名是否有效/是否需走组织审批/公证是否重做”的判断，本报告只能给出覆盖机制层面的必然结论，**其余列为材料不足、无法判断**（见第 7 节）。

---

## 2. 材料与保留制品

### 2.1 本地合成样本（不执行二进制）

- 源码：`sig-review/src/hello.c`（仅 `puts` 标记串）。
- 构建：`sig-review/scripts/01_build_samples.sh`，使用 `/usr/bin/clang` 分别 `-arch arm64`、`-arch x86_64` 编译链接，链接参数带 `-Wl,-rpath,/opt/approved/loader`（即被修改的“批准加载记录” `LC_RPATH`）；`lipo -create` 合成通用文件。日志：`sig-review/evidence/build.log`。
- 机器：Apple Silicon `arm64`，macOS 26.5.2；clang 可交叉链接 x86_64（仅编译，未运行任何产物）。
- 仓库自带签名测试基线：`ruby -Ilib -Itest test/test_code_signing.rb` → **14 runs / 253 assertions / 0 failures / 0 skips**（含 Apple `codesign --verify --strict` 接受 Ruby 签名的用例），日志 `sig-review/evidence/repo_code_signing_tests.txt`。

### 2.2 原始/修改制品各一份（已冻结，清单 `sig-review/evidence/MANIFEST_artifacts.sha256`）

| 轨道 | 角色 | 路径（工作区相对） | 大小 B | SHA-256 |
|---|---|---|---:|---|
| thin-arm64 | 原始（已签本地临时名） | `sig-review/artifacts/thin-arm64/original/hello_arm64_original.bin` | 33584 | `05044d111851ad3ef73d0f54d7fa5a1599a420982904fa7d38a9cd2d2f1c5038` |
| thin-arm64 | 修改（加载记录） | `sig-review/artifacts/thin-arm64/modified/hello_arm64_loadrecord.bin` | 33584 | `39ac63bc99d06a2da47718df169b1cb52d500b5952621cc6d058bc8eb0fbcd67` |
| fat-layout | 原始（已签通用基线） | `sig-review/artifacts/fat-layout/original/hello_fat_original.bin` | 49968 | `f1ab834aa6096f89e7fd4a5f3ff3759d1195ec1d5478b943571fd1251b835175` |
| fat-layout | 修改（仅布局） | `sig-review/artifacts/fat-layout/modified/hello_fat_layout_only.bin` | 74352 | `6db62220c544662cccd46bc033cb15e190507627e98fe22ba81602b2b90fe66b` |
| fat-loadmod | 原始（与上一行 fat 原始**字节相同的独立副本**） | `sig-review/artifacts/fat-loadmod/original/hello_fat_original.bin` | 49968 | `f1ab834aa6096f89e7fd4a5f3ff3759d1195ec1d5478b943571fd1251b835175` |
| fat-loadmod | 修改（arm64 加载记录） | `sig-review/artifacts/fat-loadmod/modified/hello_fat_arm64_loadrecord.bin` | 49968 | `8d427d607a2e8afbcc5e1eae2d0265bd23c5d94741e54c8aadfd2487429e24a8` |

未签名的合成中间件保留在 `sig-review/build/`（`hello-arm64`、`hello-x86_64`、`hello-fat`）。两个 fat 原始副本由同一签名主文件 `cp` 得到（驱动内断言逐字节相等），使每个场景目录自包含。

---

## 3. ruby-macho 实际写出与“签名目录覆盖区间”

### 3.1 CodeDirectory 覆盖的是“切片自身前缀”，不是整个外层文件

ruby-macho 的签名结构实现见 `lib/macho/code_signing.rb`：

- 嵌入签名是 `CSMAGIC_EMBEDDED_SIGNATURE (0xfade0cc0)` SuperBlob，索引槽含 CodeDirectory（slot 0）、Requirements（slot 2）、Signature（slot 0x10000）等（`lib/macho/code_signing.rb:33-39`、`lib/macho/code_signing.rb:148-160`）。
- CodeDirectory 构建时，代码页数与 `code_limit` 直接取自待签名切片字节串 `source`：
  - `n_code_slots = (source.bytesize + PAGE_SIZE - 1) / PAGE_SIZE`，`code_limit = source.bytesize`（`lib/macho/code_signing.rb:246-249`）；
  - 逐页哈希为 `digest.digest(source.byteslice(offset, PAGE_SIZE))`，**最后一页按实际剩余字节哈希（不补零到 4096）**（`lib/macho/code_signing.rb:267-269`）；
  - 仓库测试把同一语义固化为断言：`code_directory.code_limit == command.dataoff`、`n_code_slots == ceil(dataoff/4096)`，且每页哈希等于 `macho.serialize.byteslice(offset, [4096, dataoff-offset].min)` 的摘要（`test/test_code_signing.rb:311-323`）。
- `AdhocSigner#sign!` 的落盘顺序（`lib/macho/code_signing.rb:398-427`）：先把切片补齐到 16 字节对齐，记录签名起点 `dataoff = @macho.serialize.bytesize`；用 `hashes:false` 先算 SuperBlob 长度并按 16 取整得 `datasize`；回写 `LC_CODE_SIGNATURE` 的 `dataoff/datasize` 与 `__LINKEDIT` filesize；然后**以当前 `@macho.serialize`（即 `[0, dataoff)` 的切片前缀，LC_CODE_SIGNATURE 指针字段已 patched）作为 `source` 计算全部页哈希**，追加 SuperBlob 并零填充到 `datasize`。
- 因而对一个 ruby-macho 写出的签名切片，恒有：

  **签名目录代码覆盖区间（切片相对）= `[0, LC_CODE_SIGNATURE.dataoff)`，页大小 4096；签名 SuperBlob 自身位于切片相对 `[dataoff, dataoff+datasize)`，不计入代码页哈希。**

  这与 Apple 工具的认定一致：本批原始样本 `codesign -dvvv` 显示 `CodeDirectory v=20400 … hashes=N+2`，且 `codesign --verify --strict` 全部通过（见第 5.3 节）。

### 3.2 普通（thin）制品的写出路径

- `MachO::MachOFile` 把整个文件读入 `@raw_data`；`serialize` 即该字符串，`write(filename)` / `write!` 直接 `File.binwrite` 原样落盘（`lib/macho/macho_file.rb:84-86`、`lib/macho/macho_file.rb:451-463`）。
- 通用入口 `MachO.codesign!` 打开文件 → `file.codesign!` → `MachOFile#codesign!` 调 `AdhocSigner#sign!` → `file.write!`（`lib/macho.rb:29-40`、`lib/macho/macho_file.rb:444-446`）。其文档明确写道：修改已签名 Mach-O 后必须重新签名，“because the signature covers the header, load commands and all bytes preceding the signature”（`lib/macho.rb:30-31`）。
- 关键事实：ruby-macho 的通用编辑 API（如 `change_rpath`，`lib/macho/macho_file.rb:374-382`；底层 `delete_command`/`insert_command`，`lib/macho/macho_file.rb:170-245`）只在 `@raw_data` 内做等长/填充保持式改写，**不会更新或移除尾部既有 `LC_CODE_SIGNATURE` 与 CodeDirectory**。因此对已签名制品做加载记录修改并 `write` 后，旧目录仍指向原签名 blob，而它覆盖的前缀已变化 → 目录必然失配。本报告 thin 与场景 B 正是这条路径的实证。

### 3.3 通用（fat/universal）制品：切片相对位置才是签名坐标

- `FatFile` 把整个 fat 文件读入 `@raw_data`；解析时按 fat_arch 记录的 `offset/size` 切出**子串**构造每个切片：`MachOFile.new_from_bin(@raw_data[arch.offset, arch.size])`（`lib/macho/fat_file.rb:401-418`）。切片内所有偏移（段 fileoff、`LC_CODE_SIGNATURE.dataoff`、CodeDirectory 页区间）都是**相对于该切片起点**的。
- `FatFile#codesign!` 对每个切片分别 `macho.codesign!`，再调 `repopulate_resized_raw_machos` 按各 arch 的 `align` 重新计算每个切片的外层偏移/尺寸并重建 fat 头（`lib/macho/fat_file.rb:294-299`、`lib/macho/fat_file.rb:437-460`）；测试断言签名后 `macho.serialize.bytesize == arch.size` 且 `arch.offset % 2**arch.align == 0`（`test/test_code_signing.rb:147-150`）。
- 等长切片回写用 `repopulate_raw_machos`：`@raw_data[arch.offset, arch.size] = macho.serialize`（`lib/macho/fat_file.rb:423-429`）；`FatFile#write` 直接落盘 `@raw_data`（`lib/macho/fat_file.rb:313-325`）。
- 推论（场景 A 的理论根据）：**fat 头中的 arch `offset` 只决定切片在外层文件中的落点；CodeDirectory 的页哈希只依赖切片自身字节 `[0, code_limit)`。** 单纯改变 fat 布局（顺序、外层偏移、对齐、切片间填充）不改变任何切片字节，故所有架构目录的覆盖结论不变。反之，改动某一切片内部（哪怕一个加载命令字节），只影响该架构目录；其他切片是独立 Mach-O、独立目录。

### 3.4 两次安排的具体落盘方式（驱动 `sig-review/scripts/02_make_artifacts.rb`）

1. 基线：合成 fat → `MachO.codesign!` 生成 `fat-layout/original/hello_fat_original.bin`，再 `cp` 为 `fat-loadmod/original/...`；thin 合成件单独 `MachO.codesign!`。
2. 场景 A：`MachO::FatFile.new(原 fat)` 取两片 `MachOFile#serialize`（逐字切片），用 ruby-macho 的 `MachO::Headers::FatHeader/FatArch` 按**反转顺序、统一 2^14 对齐**重新装配 fat（新偏移/填充写进 fat 头与间隙），写出后再用 `MachO::FatFile.new_from_bin` 重新解析，并逐架构断言 `macho.serialize == 原始切片`。
3. 场景 B（fat）：`FatFile.new` 后定位 `cputype == :arm64` 的切片，调用 `arm64_macho.change_rpath("/opt/approved/loader", "/opt/approved/loader-v2")`；断言切片长度不变、x86_64 切片字节不变；调 `fat.send(:repopulate_raw_machos)` 经仓库私有但正是其官方回写路径写回，再 `fat.write(修改路径)`。**不重新签名**，保留旧目录作为“被修改但未重审”的现场。
4. thin 对照：`MachO::MachOFile.new(thin 原始)` → 同样 `change_rpath` → `macho.write(thin 修改路径)`。

---

## 4. 真实文件范围与目录覆盖区间（全部为字节实测）

### 4.1 签名基线 `hello_fat_original.bin`（49968 B，SHA `f1ab834a…`）

fat 头：magic `0xcafebabe`（32 位 `FatArch`，每项 20 B），`nfat_arch=2`，头+arch 表占 `[0,48)`。该布局由 ruby-macho `repopulate_resized_raw_machos` 按 lipo 原 arch 对齐重建，偏移与 lipo 初版一致但切片尺寸因签名增大。

| arch（fat 表序） | cputype/subtype | 外层切片范围 `[base,base+size)` | align | 切片 SHA-256 |
|---|---|---|---:|---|
| x86_64（index 0） | `0x01000007` / 3 | `[4096, 12912)`（base `0x1000`，size 8816） | 12（4096） | `bf36e0458f8097c4e639132a2ed03c9013daaf5a8bbf9ed42c08c51f7bff1892` |
| arm64（index 1） | `0x0100000c` / 0 | `[16384, 49968)`（base `0x4000`，size 33584） | 14（16384） | `f309a4a581b9933708996b20e37eebad2e7759b0c12c3476ae3fd3dc21b54171` |

各切片内签名目录覆盖（坐标均为**切片相对**；外层绝对区间 = base + 相对）：

| arch | `LC_CODE_SIGNATURE` 命令在切片内偏移 | `dataoff`（= CD `code_limit`） | `datasize` | CD 版本/尺寸/槽 | 目录代码覆盖区间（切片相对） | SuperBlob 外层绝对范围 | CodeDirectory SHA-256（= Apple CDHash 全值） |
|---|---:|---:|---:|---|---|---|---|
| x86_64 | 1112（`0x458`） | 8448（`0x2100`） | 368（`0x170`） | v=20400，CD len 308，`hashes=3+2`，SHA256 | `[0, 8448)` = 3 页（末页 `[8192,8448)` 256 B） | `[12544, 12912)` | `59a6c1007fe82926d7eb889aa7e6a3756810d783ceaf03fb1551ac6bd1cc1aba` |
| arm64 | 1112（`0x458`） | 33024（`0x8100`） | 560（`0x230`） | v=20400，CD len 500，`hashes=9+2`，SHA256 | `[0, 33024)` = 9 页（末页 `[32768,33024)` 256 B） | `[49408, 49968)` | `425d824e4f01ed46d51a1aae93a145bb641f2b2f032ba1dd152d6d24f01008ca` |

两个 fat 切片共用同一签名标识（`FatFile#codesign!` 以首个切片 x86_64 的 LC_UUID 派生）：`hello_fat_original-5555494434be151a8cba43c4b6b64a5c72383b12`；flags 均 `0x2(adhoc)`，特殊槽含 ruby 合成的空 Requirements（slot 2，12 B），无 Info.plist/Entitlements。

Thin 基线 `hello_arm64_original.bin`（33584 B）本身就是一个 arm64 切片：`LC_CODE_SIGNATURE` 位于文件偏移 1112，`dataoff=33024, datasize=560`，覆盖 `[0,33024)` 9 页；标识 `hello_arm64_original-55554944b3513aaf16764b08a5b3ea04910add1c`（取自该 arm64 自身 UUID `B3513AAF-…`），CD len 502，CD SHA-256 `f88c0df02f0fe891ee2f15a03e84080af7eafd7e7e32313d058920ee255a4699`。其被覆盖前缀 `[0,33024)` 与 fat 内 arm64 切片前缀逐字节相同（签名标识差异在 CD  blob 内、位于 `dataoff` 之后，不进代码页哈希），所以两处 arm64 的第 0 页目录哈希相同。

### 4.2 场景 A：仅布局重排 `hello_fat_layout_only.bin`（74352 B，SHA `6db62220…`）

新 fat 布局（驱动内用 ruby-macho 头结构装配并经 `FatFile.new_from_bin` 复检）：

| 新 fat 表序 | arch | 新外层范围 | align | 前导填充 | 与原切片比对 |
|---|---|---|---:|---:|---|
| index 0 | arm64 | `[16384, 49968)`（offset 仍 `0x4000`） | 14 | `[48,16384)` 共 16336 B 零填充 | 与原 arm64 切片**逐字节相同**（SHA `f309a4a5…`） |
| index 1 | x86_64 | `[65536, 74352)`（offset `0x10000`，由 `0x1000` 移来） | 14（原 12） | `[49968,65536)` 共 15568 B 零填充 | 与原 x86_64 切片**逐字节相同**（SHA `bf36e045…`） |

变化的字节只在：fat 头 arch 记录区 `[8,48)`（arch 顺序反转、x86_64 的 offset/align 字段）与外层填充/落点；原 x86_64 所在 `[4096,12912)` 在新文件中已是零填充区。两片的切片相对覆盖区间与 4.1 完全一致；独立复核在**新外层坐标**下重算页哈希全部通过（见 5.1）。

### 4.3 场景 B：arm64 加载记录修改 `hello_fat_arm64_loadrecord.bin`（49968 B，SHA `8d427d60…`）

- fat 头与所有切片外层范围与基线**完全相同**（驱动断言 `fat_header_layout_unchanged=true`）。
- 被改记录：arm64 切片内 `LC_RPATH` 命令位于切片偏移 **1040（`0x410`）**，`cmd=0x8000001C`、`cmdsize=40`（改写前后均为 40，ruby-macho 序列化仍按 8 字节粒度填充）、`path offset=12`；路径串起于切片偏移 1052（`0x41c`）。
- 旧路径 `/opt/approved/loader`（20 字符）+ NUL 位于 `[1052,1073)`；新路径 `/opt/approved/loader-v2`（23 字符）+ NUL 位于 `[1052,1076)`，复用同一 40 B 命令槽。
- `cmp -l` 与 Python 字节差一致：全片仅 **3 个字节**不同，切片相对区间 **`[1072,1075)`**（1-based `cmp` 位置 1073–1075）：

  | 切片偏移（0-based） | 原字节 | 新字节 | 含义 |
  |---:|---|---|---|
  | 1072 | `0x00`（旧串 NUL 终止符） | `0x2d` `'-'` | 追加后缀 `-v2` 首字符 |
  | 1073 | `0x00`（填充） | `0x76` `'v'` | |
  | 1074 | `0x00`（填充） | `0x32` `'2'` | |
  | 1075 | `0x00`（填充） | `0x00`（新串 NUL） | 同值，不计差异 |

  映射到 fat 外层绝对偏移为 `[16384+1072, 16384+1075) = [17456,17459)`。该区间落在 arm64 CodeDirectory **slot 0 覆盖页 `[0,4096)`（外层 `[16384,20480)`）** 内。
- arm64 的 `LC_CODE_SIGNATURE` 指针与整个 SuperBlob（切片 `[33024,33584)`，SHA `aa7fc9e8…`）**逐字节未变**（驱动断言 + Python `signature_blob_unchanged=true`），即目录仍是修改前的原目录、CDHash 仍为 `425d824e…`。
- 同文件 x86_64 切片 `[4096,12912)` 未被触碰：切片 SHA `bf36e045…` 与基线一致，签名 blob SHA `3c2da958…` 一致，`LC_RPATH` 仍是 `/opt/approved/loader`。
- Thin 修改件 `hello_arm64_loadrecord.bin` 的差异区间与字节值**完全相同**（`[1072,1075)`，cmp 1073–1075 八进制 `0 → 55/166/62`），签名 blob SHA 仍为 `00e80083…`。

---

## 5. 独立字节核对（三条互相独立的读取链）

### 5.1 Python 独立解析与页哈希重算（不引用 ruby-macho）

`sig-review/scripts/03_verify_independent.py` 仅用标准库 `struct/hashlib`，自行解析 fat 头、Mach-O 头/加载命令、SuperBlob 索引与 CodeDirectory 字段，按目录声明的 `code_limit/page_size/n_code_slots` 重算每页 SHA-256，并做配对字节差分。机器可读结果：`sig-review/evidence/verification.json`；人读输出：`sig-review/evidence/verify_stdout.txt`。关键结果：

- 三个**原始**制品的全部目录页均 100% 复算通过：thin arm64 9/9；fat 基线 arm64 9/9、x86_64 3/3；场景 A 修改件在新偏移下 arm64 9/9、x86_64 3/3。
- 两处加载记录修改件：被改架构均为 **8/9，唯一失配 slot 0**；目录记录的 slot 0 期望哈希与按修改后字节重算值不同（arm64 两处同一对值：目录 `840b5c3b28969d07…` vs 重算 `a17a4bd23b93254b…`），其余页仍匹配。
- 配对事实自动汇总：场景 A 两片 `slice_content_identical=true`、`modified_directory_still_fully_verifies=true`；场景 B arm64 `slice_content_identical=false`、`changed_pages=[0]`、`modified_directory_still_fully_verifies=false`；场景 B x86_64 全部保持 true。

### 5.2 `dd` + `cmp` + `shasum` 工具链核对

`sig-review/scripts/04_byte_checks.sh`（日志 `sig-review/evidence/byte_checks.txt`，抽出的切片在 `sig-review/evidence/slices/`）：

- 用 `dd bs=1 skip=… count=…` 按 fat_arch 真实范围抽取切片后 `shasum -a 256`，所得切片哈希与 Ruby 驱动、Python 三方一致（如场景 A 新位置 `layout-mod-x86_64.slice` = `bf36e045…`，与原片相同；场景 B `loadmod-mod-arm64.slice` = `2c69d2e0…`，而原 arm64 片 = `f309a4a5…`；`loadmod-mod-x86_64.slice` = `bf36e045…` 不变）。
- `cmp` 裁决：`LAYOUT arm64/x86_64: slices byte-identical (relayout only)`；`LOADMOD x86_64: slice byte-identical (untouched arch)`；两处被改 arm64 均列出同样 3 个差异字节。
- 整文件 `shasum -a 256` 与第 2.2 节清单一致；`lipo -detailed_info`、`otool -l` 关键行（`LC_RPATH`/`LC_CODE_SIGNATURE`/`dataoff`）已存档于同一日志。

### 5.3 Apple `codesign` 静态验证与 CDHash 三方对齐

`sig-review/evidence/codesign_checks.txt`（六制品默认主机架构）与 `sig-review/evidence/codesign_arch_checks.txt`（按 `--arch` 逐架构）：

- 三个原始/基线文件及场景 A 重排文件：`codesign --verify --strict` 对全部相关架构输出 `valid on disk` + `satisfies its Designated Requirement`，exit 0。**场景 A 重排后 `--arch arm64` 与 `--arch x86_64` 均 valid，且 CDHash 与基线相同**（arm64 `425d824e…2b2f`；x86_64 `59a6c100…0d783`）。
- 两处加载记录修改件：整体验证 `invalid signature (code or signature have been modified)` exit 1；按架构定位时，场景 B 文件 `--arch arm64` 明确报 **`In architecture: arm64`** exit 1，而 `--arch x86_64` 仍 valid exit 0。
- CDHash 一致性：Apple `codesign -dvvv` 的 `CandidateCDHashFull/CDHash`（对 CodeDirectory blob 整体的 SHA-256）与 Python 独立计算的 `cd_blob_sha256` 完全相同：thin arm64 `f88c0df0…a4699`、fat arm64 `425d824e…01008ca`、fat x86_64 `59a6c100…1cc1aba`。这同时证明我方对 CD 结构与覆盖区间的解析与 Apple 实现一致。
- 说明：`codesign` 在此仅作**只读静态验证/展示**，未执行任何合成 Mach-O；其对 Ruby 临时签名的接受只说明目录结构与页哈希自洽且符合格式，不代表任何正式身份或发布授权。

### 5.4 仓库制品与 32 位切片的通用性抽查

为避免结论只适配本次合成样本，另取**仓库自带通用夹具** `test/bin/fat-i386-x86_64/hello.bin`（原始 SHA `f0fb05cd…e5461`，含 32 位 `i386`（magic `0xfeedface`）与 `x86_64` 两片，夹具内含 `LC_RPATH made_up_path`），在 `$TMPDIR` 副本上用仓库 `AdhocSigner` 签名（仓库夹具本身未改动），再把 `03_verify_independent.py` 作为模块复用解析：i386 片外层 `[4096,13136)`（base 4096、size 9040）、`code_limit=8416`、3 页 3/3 通过；x86_64 片外层 `[16384,25440)`（base 16384、size 9056，恰好到 EOF）、`code_limit=8432`、3/3 通过；Apple `codesign --verify --strict` 对该副本 exit 0。日志：`sig-review/evidence/repo_fixture_crosscheck.txt`。这说明独立核对器与覆盖语义对仓库制品和 32/64 位切片同样成立。

---

## 6. 按架构的重审判断（部署可直接采用的判据）

判据（对真实正式签名同样适用，因为正式签名使用同一 CodeDirectory 页覆盖机制）：

1. 用 fat 头/`LC_CODE_SIGNATURE` 取每个架构切片的真实外层范围 `[B, B+size)` 与目录 `code_limit`（= `dataoff`），得到该架构签名覆盖的外层字节区间 `[B, B+code_limit)`。
2. 对比修改前后该切片字节；若任何差异落在覆盖区间内 → 该架构 CodeDirectory 至少一个页哈希失配（可用本报告脚本重算定位 slot）→ **该架构的嵌入正式签名已不能覆盖修改后的加载记录/代码，必须重审并重签**（正式流程还包括证书身份、requirements/entitlements、公证与装订等，按组织发布制度执行）。
3. 若差异只在 fat 容器层（arch 表/偏移/对齐/填充/顺序），所有切片字节不变且目录复算通过 → **各架构 Mach-O 签名无需因布局变化重审**；但外层整文件哈希/发布清单必须更新。

对本批样本的映射：

- **需要重审（字节证据充分）**：
  - 普通 arm64 制品 `thin-arm64/modified/hello_arm64_loadrecord.bin` 对应的 arm64 正式签名——`LC_RPATH` 记录修改位于覆盖前缀第 0 页，目录 slot 0 失配，Apple 验证无效。
  - 通用制品场景 B `fat-loadmod/modified/hello_fat_arm64_loadrecord.bin` 中的 **arm64 架构正式签名**——同样 3 字节改动使 arm64 目录 slot 0 失配，`codesign --arch arm64` 明确判该架构无效。
- **不需要因本次修改重审（覆盖完整、原证据保留）**：
  - 场景 A 重排通用文件中的 **arm64 与 x86_64 两份架构签名**——切片字节与 CD 全部不变，新偏移下 Python 全页通过、Apple 按架构验证 valid、CDHash 不变。
  - 场景 B 通用文件中的 **x86_64 架构签名**——切片逐字节未变（SHA `bf36e045…`）、3/3 页通过、`codesign --arch x86_64` valid；它就是“外层散列改变时仍保持原证据”的那个切片：外层 SHA 由 `f1ab834a…` 变为 `8d427d60…`，而 x86_64 切片及其目录/签名 blob 完全保持原始证据。
  - 场景 A 中外层 SHA 由 `f1ab834a…` 变为 `6db62220…` 时，**两个切片都**保持原证据（arm64 `f309a4a5…`、x86_64 `bf36e045…`）。
- **流程性提醒（非 Mach-O 签名失效）**：场景 A/B 都会改变外层整文件哈希；部署系统若以整包 SHA-256 作为发布凭据/清单钉值，必须刷新该记录。通用制品即使只有一个架构被改，发布物仍是同一个 fat 文件，通常需要重新产出/分发该通用制品并更新版本与清单；但“重审哪份**正式签名**”的字节级答案是被改架构那一份，未改架构的切片签名在技术上仍然有效。

---

## 7. 因材料不足无法判断的事项

本任务限定“只用本地合成或仓库制品和静态分析”，且临时签名不得为发布背书，因此以下结论**不能**从现有材料得出，需部署方用真实发布材料补齐后判断：

1. **真实正式签名的身份与状态**：工作区没有任何正式（Developer ID / 企业 / 其他 CA）签名制品、证书链、描述文件、`Requirements`/Entitlements 正式内容或签名槽 CMS；本报告的签名全部是 Ruby 临时 ad-hoc（无 Team ID、无证书）。故无法核对某份正式签名的证书有效性、信任链、吊销状态、团队/标识符，也不能断言组织审批/重审流程的具体要求。
2. **公证（notarization）与装订（stapling）**：没有真实公证票据或 `stapler` 记录。场景 B 改动后被改架构必然需要重新签名并通常需重新公证；场景 A 仅布局变化是否影响既有公证票据/装订或发布流水线的公证校验，取决于 Apple 公证对 fat 布局/外层哈希的具体绑定方式与组织流程，本材料无法实证。建议在真实制品上用 `xcrun stapler validate <fat>`、`spctl -a -vv <fat>`、`codesign --verify --deep --strict` 复核（本环境按要求未对样本做任何执行类操作，且临时样本不应用于此类发布判断）。
3. **外层/容器级发布签名或清单**：没有 DMG/PKG/zip、部署清单、哈希钉、SBOM 或外层签名（如安装包签名、制品库 attestation）。场景 A 证明 Mach-O 内各架构目录不受布局影响，但“外层正式签名/发布记录是否必须重审”取决于是否存在覆盖整个 fat 文件的外层签名或哈希策略——材料缺失，标记为无法判断；可直接用第 8 节命令比对清单哈希。
4. **尺寸变化分支**：本次两处加载记录改写都保持命令 `cmdsize` 与文件/切片长度不变（3 字节写入既有填充槽）。若实际修改经 `add_command`/插入导致 `sizeofcmds` 增长、超过 header pad 或引发段/签名位移，则 `dataoff/code_limit` 与 fat arch size/offset 都会变化，必须用本报告脚本对**修改后文件重新解析**覆盖区间后再下结论（核对器本身按实际字段计算，可直接复用）。
5. **仓库外的真实制品**：任务要求不使用仓库外制品；`test/bin/` 内仓库夹具未被改动（所有写入都在 `sig-review/artifacts/` 与 `$TMPDIR`）。若部署方提供真实线上 Mach-O，应把本流程的脚本指向该文件重跑，结论模板不变。

---

## 8. 复现与部署侧复核入口

一键复现（重建合成件 → ruby-macho 签名/改写作 → Python 独立核对 → dd/codesign 取证 → 清单）：

```bash
cd sig-review
./scripts/run_all.sh
```

仅对已冻结制品重新核对（不重新生成）：

```bash
python3 sig-review/scripts/03_verify_independent.py     # 产出 evidence/verification.json
bash   sig-review/scripts/04_byte_checks.sh             # dd/cmp/shasum/otool/codesign
bash   sig-review/scripts/05_arch_codesign.sh           # 逐架构 codesign
cat    sig-review/evidence/MANIFEST_artifacts.sha256    # 六份保留制品哈希
```

部署方对**真实正式制品**的最小判据命令（只读静态）：

```bash
# 1) 外层哈希与发布清单比对
shasum -a 256 <artifact>
# 2) 通用文件逐架构验证与 CDHash（CDHash 即目录 blob 的 SHA-256）
lipo -detailed_info <fat>
codesign -dv --verbose=4 --arch arm64  <fat>
codesign -dv --verbose=4 --arch x86_64 <fat>
codesign --verify --strict --verbose=2 --arch arm64  <fat>
codesign --verify --strict --verbose=2 --arch x86_64 <fat>
# 3) 用本报告的独立核对器思路重算各页哈希（脚本可直接改 TRACKS 路径复用）
python3 sig-review/scripts/03_verify_independent.py
```

判定规则：某架构 `codesign --verify --arch <arch>` 报 `code or signature have been modified` / 页哈希 slot 失配，或字节差分落入该架构 `[slice_base, slice_base+code_limit)`，即该架构正式签名需重审；若仅 fat 头/布局变化且逐切片哈希与 CD 复算全部通过，则架构签名无需重审，只需更新外层哈希/清单与容器级记录。

---

## 9. 证据文件索引（`sig-review/evidence/`）

- `ruby_driver_summary.json` / `ruby_driver_stdout.txt`：ruby-macho 驱动的全部偏移、哈希与内置断言结果。
- `verification.json`：独立 Python 解析的完整结构、逐页哈希结果与配对结论（机器可读）。
- `verify_stdout.txt` / `verify_stdout_report.txt`：人读核对报告。
- `byte_checks.txt` / `byte_checks_console.txt`：`shasum`、`dd` 抽片、`cmp`、`file`、`lipo`、`otool` 日志。
- `codesign_checks.txt`：六制品 `codesign -dvvv` 与整体 `--verify --strict` 输出。
- `codesign_arch_checks.txt`：三个通用文件按 `arm64/x86_64` 的展示与验证（含 `In architecture: arm64` 定位）。
- `slices/*.slice`：`dd` 按真实 fat 范围抽出的切片副本。
- `MANIFEST_artifacts.sha256`：六份原始/修改制品的 SHA-256 清单。
- `build.log`、`repo_code_signing_tests.txt`：合成构建与仓库测试基线日志。
- `repo_fixture_crosscheck.txt`：仓库 i386+x86_64 fat 夹具副本的签名/独立解析/Apple 验证抽查。

**最终立场**：在本地合成样本上，字节与三方工具证据一致地表明——场景 A（纯切片布局变化）不触及任何架构签名目录的覆盖区间，arm64 与 x86_64 正式签名均无需因布局重审；场景 B（arm64 批准加载记录 `LC_RPATH` 被改 3 字节）只破坏 arm64 目录第 0 页，arm64 正式签名必须重审，x86_64 签名与原始证据完整保留。所有签名均为临时 ad-hoc 样本，发布级正式签名/公证/外层记录的最终判定需补充真实材料（第 7 节）。
