# Wheel 安装目录取证审计（机器生成明细）

- 生成时间（UTC）：2026-12-01T22:47:36.867814+00:00
- 审计解释器：`/Users/apple/Documents/用户反馈项目/run-control/follow-up-20261202-06/jobs/58297/workspace/.venv/bin/python` / Python `3.12.11` / magic `cb0d0d0a`
- 原件 wheel：`/tmp/claude-501/wf-demo-K7sSJb/wheel/forensicdemo-1.0.0-py3-none-any.whl` sha256=`e9ff098941fb15402fef8cd961a5e5b39f272fb98fd9f740ab95627a4706837b`
- 安装根（临时目录）：`/private/tmp/claude-501/wf-demo-K7sSJb/site`
- 原始 RECORD（wheel 内）：`forensicdemo-1.0.0.dist-info/RECORD`，8 行
- 安装后 RECORD（安装目录）：`/private/tmp/claude-501/wf-demo-K7sSJb/site/forensicdemo-1.0.0.dist-info/RECORD`，8 行

## 分类计数

| 类别 | 数量 | 含义 |
|---|---:|---|
| `bytecode-not-generated` | 1 | 应有但未生成的 .pyc，关联具体失败阶段 |
| `copied-from-wheel` | 8 | 安装器从 wheel 原件逐字节复制（两份 RECORD 可交叉核对） |
| `locally-generated-bytecode` | 3 | 本地字节码阶段产生的 .pyc（不出现在 installer 库写的 RECORD 中） |

## 对象分类与字节核对

| 对象（相对安装根） | 分类 | 原始RECORD | 安装后RECORD | 复制核对 | 字节码核对 / 失败阶段 |
|---|---|:-:|:-:|---|---|
| `fdpkg/__init__.py` | `copied-from-wheel` | 是 | 是 | 安装后hash=True；原始hash=True；wheel字节一致=True | — |
| `fdpkg/alpha.py` | `copied-from-wheel` | 是 | 是 | 安装后hash=True；原始hash=True；wheel字节一致=True | — |
| `fdpkg/beta.py` | `copied-from-wheel` | 是 | 是 | 安装后hash=True；原始hash=True；wheel字节一致=True | — |
| `fdpkg/broken.py` | `copied-from-wheel` | 是 | 是 | 安装后hash=True；原始hash=True；wheel字节一致=True | — |
| `fdpkg/data/seed.txt` | `copied-from-wheel` | 是 | 是 | 安装后hash=True；原始hash=True；wheel字节一致=True | — |
| `forensicdemo-1.0.0.dist-info/METADATA` | `copied-from-wheel` | 是 | 是 | 安装后hash=True；原始hash=True；wheel字节一致=True | — |
| `forensicdemo-1.0.0.dist-info/RECORD` | `copied-from-wheel` | 是 | 是 | 安装后hash=None；原始hash=None；wheel字节一致=False | — |
| `forensicdemo-1.0.0.dist-info/WHEEL` | `copied-from-wheel` | 是 | 是 | 安装后hash=True；原始hash=True；wheel字节一致=True | — |
| `fdpkg/__pycache__/__init__.cpython-312.pyc` | `locally-generated-bytecode` | 否 | 否 | —（RECORD 未登记） | 源=`fdpkg/__init__.py`；magic=True；头校验=True；marshal=True；代码对象一致=True；重编译整文件一致=True |
| `fdpkg/__pycache__/alpha.cpython-312.pyc` | `locally-generated-bytecode` | 否 | 否 | —（RECORD 未登记） | 源=`fdpkg/alpha.py`；magic=True；头校验=True；marshal=True；代码对象一致=True；重编译整文件一致=True |
| `fdpkg/__pycache__/beta.cpython-312.pyc` | `locally-generated-bytecode` | 否 | 否 | —（RECORD 未登记） | 源=`fdpkg/beta.py`；magic=True；头校验=True；marshal=True；代码对象一致=True；重编译整文件一致=True |
| `fdpkg/__pycache__/broken.cpython-312.pyc` | `bytecode-not-generated` | 是 | 是 | 源 `fdpkg/broken.py` 已复制且 hash 可核 | **未生成**；阶段=`bytecode_generate`；PyCompileError: invalid syntax（line 15） |

## 两份 RECORD 的逐路径对账（分析时连接，文件始终分离）

| 路径 | 原始RECORD | 安装后RECORD | 字段完全一致 |
|---|:-:|:-:|:-:|
| `fdpkg/__init__.py` | 有 | 有 | True |
| `fdpkg/alpha.py` | 有 | 有 | True |
| `fdpkg/beta.py` | 有 | 有 | True |
| `fdpkg/broken.py` | 有 | 有 | True |
| `fdpkg/data/seed.txt` | 有 | 有 | True |
| `forensicdemo-1.0.0.dist-info/METADATA` | 有 | 有 | True |
| `forensicdemo-1.0.0.dist-info/RECORD` | 有 | 有 | True |
| `forensicdemo-1.0.0.dist-info/WHEEL` | 有 | 有 | True |

## 字节码证据（离线核对）

### `fdpkg/__pycache__/__init__.cpython-312.pyc`

- sha256：`3b3ba093f304b09a9cb494122c0fe5eba9db0e5457e64f9e6edf42ecad0fbb27`，大小 688 字节
- 头部：`{'magic_hex': 'cb0d0d0a', 'flags': 0, 'hash_based': False, 'source_mtime_epoch_seconds': 1796165256, 'source_size': 385, 'validation_mode': 'timestamp'}`
- magic 与审计解释器一致：True
- 时间戳字段与源文件 mtime/size 一致：True
- marshal 加载成功：True；内嵌文件名 `/private/tmp/claude-501/wf-demo-K7sSJb/site/fdpkg/__init__.py`
- 与同源重编译的代码对象 marshal 字节一致：True
- 与独立重编译 .pyc 整文件字节一致：True

### `fdpkg/__pycache__/alpha.cpython-312.pyc`

- sha256：`8a0b7410162c4e8719e47820c5cb5b75c0e1c2e700109f6b822d75d5946ab157`，大小 704 字节
- 头部：`{'magic_hex': 'cb0d0d0a', 'flags': 0, 'hash_based': False, 'source_mtime_epoch_seconds': 1796165256, 'source_size': 306, 'validation_mode': 'timestamp'}`
- magic 与审计解释器一致：True
- 时间戳字段与源文件 mtime/size 一致：True
- marshal 加载成功：True；内嵌文件名 `/private/tmp/claude-501/wf-demo-K7sSJb/site/fdpkg/alpha.py`
- 与同源重编译的代码对象 marshal 字节一致：True
- 与独立重编译 .pyc 整文件字节一致：True

### `fdpkg/__pycache__/beta.cpython-312.pyc`

- sha256：`be0e57fb513e7f36bdd25633ddbc4230cf530959d749930f6b4a577d39191f9f`，大小 620 字节
- 头部：`{'magic_hex': 'cb0d0d0a', 'flags': 0, 'hash_based': False, 'source_mtime_epoch_seconds': 1796165256, 'source_size': 309, 'validation_mode': 'timestamp'}`
- magic 与审计解释器一致：True
- 时间戳字段与源文件 mtime/size 一致：True
- marshal 加载成功：True；内嵌文件名 `/private/tmp/claude-501/wf-demo-K7sSJb/site/fdpkg/beta.py`
- 与同源重编译的代码对象 marshal 字节一致：True
- 与独立重编译 .pyc 整文件字节一致：True

## 生成失败的具体阶段（保留）

### `fdpkg/broken.py` -> 期望 `fdpkg/__pycache__/broken.cpython-312.pyc`

- 失败阶段：`bytecode_generate`
- 阶段动作：py_compile.compile(doraise=True, optimize=0) for fdpkg/broken.py
- 异常包装：`PyCompileError`
- 错误信息：`  File "/private/tmp/claude-501/wf-demo-K7sSJb/site/fdpkg/broken.py", line 15
    return first +
                  ^
SyntaxError: invalid syntax
`
- SyntaxError：`invalid syntax`，文件 `/private/tmp/claude-501/wf-demo-K7sSJb/site/fdpkg/broken.py`，行 15 列 19，源码文本 `    return first +
`
- 解释：复制阶段只做字节拷贝、不解析 Python，因此源文件与原始 RECORD 哈希均正常；失败发生在其后的本地字节码生成阶段，故目标 .pyc 不存在，安装目录呈“不完整”状态。

