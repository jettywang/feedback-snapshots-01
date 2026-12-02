# ruby-macho 受控多切片修改验证报告

- 任务：FB-20261203-WORK-58335《多切片修改的写入边界》
- 生成时间：2026-12-03 00:56:31 +0800
- Ruby：4.0.7（ruby）
- ruby-macho：7.0.0，加载自 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261203-0000/jobs/58335/workspace/lib/macho.rb`
- 仓库根：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261203-0000/jobs/58335/workspace`
- 临时验证目录（$TMPDIR）：`/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631`
- 外部独立校验：`/usr/bin/otool`

验证对象是仓库自带的两类 fat 切片组合：`fat-i386-x86_64`（i386 + x86_64）
与 `fat-i386-ppc`（i386 + ppc/ppc7400）。所有修改只作用于 `/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631` 下的副本，
仓库 `test/bin` 中的原始切片文件全程只读，并在每个场景前后比对 SHA-256。

## 场景一：声明全体更新，两类仓库切片全部成功

### 场景一/二 · fat-i386-x86_64（第一类仓库切片：i386 + x86_64）

- 仓库原始制品：`fat-i386-x86_64/libextrahello.dylib`
- 仓库原始 SHA-256：`40be65998f84b8ad6dafaf7815710ddad397dd1b25ab46ef5f8e472bd9b39033`
- 临时副本：`/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/success-libextrahello.dylib`
- 批准迁移：`libfathello.dylib` → `@rpath/approved/libfathello.dylib`，范围 `:all`

候选切片结果（暂存候选上的逐片判定）：

| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |
| --- | --- | --- | --- | --- |
| 0 | i386 | i386 | updated | - |
| 1 | x86_64 | x86_64 | updated | - |

结果边界：`committed=true`，`commit_reason=committed`，
**实际落盘切片 `landed_archs=[:i386, :x86_64]`**，输出 SHA-256=`5799afe96c5b6d8c4b885e74c0e55ac533bd3c0e629e04c424965467913dc9d1`。

落盘后重新解析每个切片的迁移名命中情况（列依次为 新名/旧名）：

| 序号 | 架构类 | 子类型 | 新名命中, 旧名仍在 |
| --- | --- | --- | --- |
| 0 | i386 | i386 | yes, no |
| 1 | x86_64 | x86_64 | yes, no |

`otool -L` 独立校验（仅架构头与相关行）：

```
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/success-libextrahello.dylib (architecture i386):
	@rpath/approved/libfathello.dylib (compatibility version 0.0.0, current version 0.0.0, lazy)
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/success-libextrahello.dylib (architecture x86_64):
	@rpath/approved/libfathello.dylib (compatibility version 0.0.0, current version 0.0.0, lazy)
```

  - [PASS] 全体成功：[:i386, :x86_64] 所有切片均提交 — landed=[:i386, :x86_64]
  - [PASS] 全体成功：落盘后每个切片都含新位置、不含旧位置
  - [PASS] 全体成功：otool 在每个架构下都看到新位置
  - [PASS] 全体成功：仓库原始切片 SHA-256 未变
  - [PASS] 全体成功：临时目录无残留暂存文件

### 场景一/二 · fat-i386-ppc（第二类仓库切片：i386 + ppc）

- 仓库原始制品：`fat-i386-ppc/libextrahello.dylib`
- 仓库原始 SHA-256：`c997e1fb84d9dd89653b10894dbd52d7b74b4fddc78e1a70db2c729f61074aae`
- 临时副本：`/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/success-libextrahello.dylib`
- 批准迁移：`fat-i386-ppc/libhello.dylib` → `@rpath/approved/libhello.dylib`，范围 `:all`

候选切片结果（暂存候选上的逐片判定）：

| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |
| --- | --- | --- | --- | --- |
| 0 | i386 | i386 | updated | - |
| 1 | ppc | ppc7400 | updated | - |

结果边界：`committed=true`，`commit_reason=committed`，
**实际落盘切片 `landed_archs=[:i386, :ppc]`**，输出 SHA-256=`e365ac338b086bdbe6be8dca63e691552b4147b18343e3bb16cfe45d48064ec2`。

落盘后重新解析每个切片的迁移名命中情况（列依次为 新名/旧名）：

| 序号 | 架构类 | 子类型 | 新名命中, 旧名仍在 |
| --- | --- | --- | --- |
| 0 | i386 | i386 | yes, no |
| 1 | ppc | ppc7400 | yes, no |

`otool -L` 独立校验（仅架构头与相关行）：

```
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/success-libextrahello.dylib (architecture i386):
	@rpath/approved/libhello.dylib (compatibility version 0.0.0, current version 0.0.0, reexport)
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/success-libextrahello.dylib (architecture ppc7400):
	@rpath/approved/libhello.dylib (compatibility version 0.0.0, current version 0.0.0, reexport)
```

  - [PASS] 全体成功：[:i386, :ppc] 所有切片均提交 — landed=[:i386, :ppc]
  - [PASS] 全体成功：落盘后每个切片都含新位置、不含旧位置
  - [PASS] 全体成功：otool 在每个架构下都看到新位置
  - [PASS] 全体成功：仓库原始切片 SHA-256 未变
  - [PASS] 全体成功：临时目录无残留暂存文件

## 场景二：只批准修改某一类架构（单改）

### 场景一/二 · fat-i386-x86_64（第一类仓库切片：i386 + x86_64） — 仅批准 `x86_64`

- 批准范围：`x86_64`；未批准切片：`i386`（应为 `:skipped`）
- 候选结果：

| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |
| --- | --- | --- | --- | --- |
| 0 | i386 | i386 | skipped | - |
| 1 | x86_64 | x86_64 | updated | - |

**实际落盘切片 `landed_archs=[:x86_64]`**。

- 获批切片 `x86_64` 新位置存在：`true`，旧位置残留：`false`
- 未批切片 `i386` 旧位置仍在：`true`，新位置误入：`false`
- 未批切片与仓库原始切片逐字节相同：`true`

`otool -L` 独立校验：

```
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/single-x86_64-libextrahello.dylib (architecture i386):
	libfathello.dylib (compatibility version 0.0.0, current version 0.0.0, lazy)
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/single-x86_64-libextrahello.dylib (architecture x86_64):
	@rpath/approved/libfathello.dylib (compatibility version 0.0.0, current version 0.0.0, lazy)
```

  - [PASS] 单改：仅 x86_64 落盘 — landed=[:x86_64]
  - [PASS] 单改：x86_64 切片完成迁移
  - [PASS] 单改：i386 切片保持原样（名称与字节）
  - [PASS] 单改：仓库原始切片 SHA-256 未变

### 场景一/二 · fat-i386-ppc（第二类仓库切片：i386 + ppc） — 仅批准 `ppc`

- 批准范围：`ppc`；未批准切片：`i386`（应为 `:skipped`）
- 候选结果：

| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |
| --- | --- | --- | --- | --- |
| 0 | i386 | i386 | skipped | - |
| 1 | ppc | ppc7400 | updated | - |

**实际落盘切片 `landed_archs=[:ppc]`**。

- 获批切片 `ppc` 新位置存在：`true`，旧位置残留：`false`
- 未批切片 `i386` 旧位置仍在：`true`，新位置误入：`false`
- 未批切片与仓库原始切片逐字节相同：`true`

`otool -L` 独立校验：

```
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/single-ppc-libextrahello.dylib (architecture i386):
	fat-i386-ppc/libhello.dylib (compatibility version 0.0.0, current version 0.0.0, reexport)
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/single-ppc-libextrahello.dylib (architecture ppc7400):
	@rpath/approved/libhello.dylib (compatibility version 0.0.0, current version 0.0.0, reexport)
```

  - [PASS] 单改：仅 ppc 落盘 — landed=[:ppc]
  - [PASS] 单改：ppc 切片完成迁移
  - [PASS] 单改：i386 切片保持原样（名称与字节）
  - [PASS] 单改：仓库原始切片 SHA-256 未变

## 场景三：声明全体更新，但一个切片做不到（中途失败）

使用仓库内置的独立构建变体 `fat-i386-x86_64/libinconsistent.dylib`（由 `test/src/make-inconsistent.sh`
把 `i386/libhello.dylib` 与 `x86_64/libextrahello.dylib` lipo 合成）：

| 序号 | 架构类 | 子类型 | 各切片嵌入的动态库 |
| --- | --- | --- | --- |
| 0 | i386 | i386 | /usr/lib/libSystem.B.dylib |
| 1 | x86_64 | x86_64 | /usr/lib/libz.1.dylib<br>/usr/lib/libSystem.B.dylib<br>x86_64/libhello.dylib |

批准迁移 `x86_64/libhello.dylib` → `@rpath/approved/libhello.dylib` 并声明范围 `:all`。该名称只存在于 x86_64 切片
（它是 x86_64 变体的 lazy 加载项），i386 切片没有这个候选。

逐片候选复查结果：

| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |
| --- | --- | --- | --- | --- |
| 0 | i386 | i386 | failed | MachO::DylibUnknownError: No such dylib name: x86_64/libhello.dylib |
| 1 | x86_64 | x86_64 | updated | - |

边界判定：`committed=false`，`commit_reason=slice_failures`，
**实际落盘切片 `landed_archs=[]`**；
失败候选 `failed_candidates=["i386#0(MachO::DylibUnknownError)"]`；
已成功的暂存候选 `updated_candidate_archs=[:x86_64]`（未发布）。

失败后临时制品 SHA-256：`76cb0f5bd698a9c7e42f80c9ea17f30f5b0dd86ee437a8abe7842940530ae795`（运行前 `76cb0f5bd698a9c7e42f80c9ea17f30f5b0dd86ee437a8abe7842940530ae795`），
与仓库原始 fixture 的副本完全一致：`true`。

失败后 `otool -L` 仍显示原始双切片：

```
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/midfail-libinconsistent.dylib (architecture i386):
/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631/midfail-libinconsistent.dylib (architecture x86_64):
	x86_64/libhello.dylib (compatibility version 0.0.0, current version 0.0.0, lazy)
```

  - [PASS] 中途失败：全体声明下不提交
  - [PASS] 中途失败：实际落盘切片为空（无半更新）
  - [PASS] 中途失败：失败候选可复查且定位到 i386 切片
  - [PASS] 中途失败：可行的 x86_64 候选被记录但未发布
  - [PASS] 中途失败：临时制品字节未变且仍可解析
  - [PASS] 中途失败：磁盘上的 x86_64 仍指向旧位置
  - [PASS] 中途失败：仓库原始 fixture SHA-256 未变
  - [PASS] 中途失败：目录无残留暂存文件
调用者复查失败候选后，改用单类批准 `:x86_64` 在新副本上重试：
`committed=true`，**实际落盘切片 `[:x86_64]`**。

| 序号 | 架构类 | 子类型 | 新名命中, 旧名仍在 |
| --- | --- | --- | --- |
| 0 | i386 | i386 | no, no |
| 1 | x86_64 | x86_64 | yes, no |

  - [PASS] 收窄恢复：仅 x86_64 成功落盘
  - [PASS] 收窄恢复：仓库原始 fixture SHA-256 未变

## 场景四：反例边界 —— 一个切片头部空间不足，全体提交被阻止

对 `fat-i386-x86_64/libextrahello.dylib` 逐片探针测得可容纳的最长新名长度：i386=1807，x86_64=1383（旧名长度 17）。
取新名长度 1384（= x86_64 上限 + 1），预期 i386 仍可改、x86_64 因 header pad 不足抛 `HeaderPadError`。

逐片候选结果：

| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |
| --- | --- | --- | --- | --- |
| 0 | i386 | i386 | updated | - |
| 1 | x86_64 | x86_64 | failed | MachO::HeaderPadError: Updated load commands do not fit in the header of .  needs to be relinked, possibly with -headerpad or -headerpad_max_install_names |

`committed=false`，**实际落盘切片 `[]`**；
临时制品 SHA-256 前后一致：`true`。

  - [PASS] 空间反例：i386 候选可改、x86_64 空间不足失败 — ["i386=updated", "x86_64=failed"]
  - [PASS] 空间反例：全体声明下不发布，原临时制品保持不变

## 结论：实际落盘的切片与原制品能否发布

| 验证场景 | 仓库切片类型 | 批准范围 | 提交结果 | 实际落盘切片 | 原制品/候选制品状态 |
| --- | --- | --- | --- | --- | --- |
| 场景一-A 全体成功 | fat-i386-x86_64 | `:all` | committed | `[:i386, :x86_64]` | 仓库 fixture SHA 不变；临时成品经 ruby-macho 与 otool 双重复核 |
| 场景一-B 全体成功 | fat-i386-ppc | `:all` | committed | `[:i386, :ppc]` | 仓库 fixture SHA 不变；临时成品经 ruby-macho 与 otool 双重复核 |
| 场景二-A 单改 | fat-i386-x86_64 | `:x86_64` | committed | `[:x86_64]` | i386 切片与原片逐字节相同；仓库 fixture SHA 不变 |
| 场景二-B 单改 | fat-i386-ppc | `:ppc` | committed | `[:ppc]` | i386 切片与原片逐字节相同；仓库 fixture SHA 不变 |
| 场景三 中途失败 | fat-i386-x86_64/libinconsistent | `:all` | 未提交 | `[]` | 失败候选副本与原 fixture 字节一致且可解析；仓库原制品从未被写 |
| 场景三 收窄恢复 | 同上 | `:x86_64` | committed | `[:x86_64]` | 仅获批切片落盘 |
| 场景四 空间不足 | fat-i386-x86_64 | `:all` | 未提交 | `[]` | 候选副本字节不变，原制品仍可解析/发布 |

**发布判断：**

- 成功边界内（场景一、二及场景三收窄恢复）：原子 rename 发布的临时成品在落盘前
  已由 ruby-macho 重新解析校验，并由 `/usr/bin/otool -L` 独立确认每个声明切片的新位置；
  这些成品是结构完整、可继续签名/发布的通用 Mach-O。
- 失败边界外（场景三、四）：受控入口只在同目录暂存副本上工作，任何在范围切片失败都会
  放弃暂存文件且不执行 rename，因此调用者面对的正常制品路径永远不会出现半更新；
  报告中的失败候选（架构序号、CPU 类、异常类型与消息）可供复查，随后可用更窄的 `:archs`
  批准重新执行。
- 仓库内两类原始切片 fixture 在全部场景后 SHA-256 与运行前一致，原始制品仍可发布；
  本验证的所有写入都发生在 `/tmp/claude-501/ruby-macho-controlled-verify-89573-20261203-005631`。

## 检查汇总

- 检查项总数：30
- 失败项：0（全部通过）

