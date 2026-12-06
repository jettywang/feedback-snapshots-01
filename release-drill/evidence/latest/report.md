# setuptools-scm 新旧接入本地发布演练报告

- Run ID: `20261207-020405`
- 标签 / 期望版本: `v1.2.3` -> `1.2.3`
- 生成时间: 2026-12-07T02:04:05
- 演练解释器: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/58593/workspace/release-drill/.venv/bin/python` (Python 3.11.15)
- setuptools: `79.0.1`; wheel: `0.46.3`; setuptools-scm: `9.2.2` (/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/58593/workspace/release-drill/.venv/lib/python3.11/site-packages/setuptools_scm/__init__.py)
- pyproject-hooks: `1.2.0`; build: `1.5.0`; git: `git version 2.50.1 (Apple Git-155)`

## 1. 逐尝试核对表（准备元数据 vs 正式 wheel）

| 案例 / 尝试 | 接入配置 | prep rc | METADATA Version | wheel 文件版本 | wheel METADATA | 包内 `_version.py` | 运行时 import | 闸门 | 去向 |
|---|---|---:|---|---|---|---|---|---|---|
| legacy<br>attempt1-old-entry | 旧入口 `setup.py` 的 `use_scm_version` | 0 | 1.2.3 | 1.2.3 | 1.2.3 | 1.2.3 | 1.2.3 | ✅ 放行 | `legacy/drilllegacy-1.2.3-py3-none-any.whl`, `legacy/setup-py-bdist/drilllegacy-1.2.3-py3-none-any.whl` |
| new-good<br>attempt1-pyproject-dynamic | 新入口 `pyproject`：`dynamic=["version"]` + `[tool.setuptools_scm]` | 0 | 1.2.3 | 1.2.3 | 1.2.3 | 1.2.3 | 1.2.3 | ✅ 放行 | `new-good/drillnew-1.2.3-py3-none-any.whl`, `new-good/python-build/drillnew-1.2.3-py3-none-any.whl` |
| new-broken<br>attempt1-prep-ok-wheel-fail | 新入口配置；prep 后注入错误 package-dir | 0 | 1.2.3 | — | — | — | — | ⛔ wheel_phase_exit_zero<br>wheel_artifact_present | 无 wheel（构建失败） |
| new-broken<br>attempt2-config-fixed-retry | 新入口配置；prep 后注入错误 package-dir | 0 | 1.2.3 | 1.2.3 | 1.2.3 | 1.2.3 | 1.2.3 | ✅ 放行 | `new-broken/drillmig-1.2.3-py3-none-any.whl` |
| new-stale<br>attempt1-simple-no-version-file | 新入口 simple 表，未配 `version_file` | 0 | 1.2.3 | 1.2.3 | 1.2.3 | 0.9.0 | 0.9.0 | ⛔ version_file_version_matches_tag<br>runtime_import_version_matches_tag | 隔离 `quarantine/new-stale/drillstale-1.2.3-py3-none-any.whl` |
| new-stale<br>attempt2-version-file-fixed | 新入口 simple 表，未配 `version_file` | 0 | 1.2.3 | 1.2.3 | 1.2.3 | 1.2.3 | 1.2.3 | ✅ 放行 | `new-stale/drillstale-1.2.3-py3-none-any.whl` |
| new-nogit<br>attempt1-no-vcs | 新入口配置，但目录无 Git 元数据 | 1 | — | — | — | — | — | ⛔ prep_metadata_version_is_tag<br>wheel_phase_exit_zero<br>wheel_artifact_present | 无 METADATA（准备失败） |

## 2. 关键失败循环的实跑证据

### 2.1 new-broken：准备成功但 wheel 构建失败 → 修复重试

- prep 成功且 METADATA 版本为 `1.2.3`: **True**
- 注入错误 `package-dir = {"" = "src"}` 后 wheel 阶段失败: **True**
- wheel 日志关键报错：

```
running build_py
error: package directory 'src/drillmig' does not exist
Traceback (most recent call last):
  File "/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/58593/workspace/release-drill/bin/pep517_probe.py", line 98, in <module>
    raise SystemExit(main())
  File "/Users/apple/miniconda3/lib/python3.11/site-packages/pyproject_hooks/_impl.py", line 256, in build_wheel
    return self._call_hook(
           ^^^^^^^^^^^^^^^^
  File "/Users/apple/miniconda3/lib/python3.11/site-packages/pyproject_hooks/_impl.py", line 392, in _call_hook
    self._subprocess_runner(
  File "/Users/apple/miniconda3/lib/python3.11/site-packages/pyproject_hooks/_impl.py", line 83, in default_subprocess_runner
    check_call(cmd, cwd=cwd, env=env)
  File "/Users/apple/miniconda3/lib/python3.11/subprocess.py", line 413, in check_call
    raise CalledProcessError(retcode, cmd)
subprocess.CalledProcessError: Command '['/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/58593/workspace/release-drill/.venv/bin/python', '/Users/apple/miniconda3/lib/python3.11/site-packages/pyproject_hooks/_in_process/_in_process.py', 'build_wheel', '/tmp/claude-501/tmpcjc482qz']' returned non-zero exit status 1.
```
- 修复动作：restore correct flat-layout pyproject.toml; remove build/ and *.egg-info; retry
- 重试全流程闸门通过: **True**；制品发布到 `publish/new-broken/`

### 2.2 new-stale：同一版本字符串仍不足以放行

- 准备目录 METADATA / wheel 文件名版本: `1.2.3`
- wheel 内 `drillstale/_version.py`: `0.9.0`
- 解包后 `import drillstale; drillstale.__version__`: `0.9.0`
- 闸门拦截并隔离: **True** → `publish/quarantine/new-stale/`
- 修复（set [tool.setuptools_scm].version_file and drop the tracked stale file）后重试通过: **True** → `publish/new-stale/`

### 2.3 new-nogit：元数据准备阶段失败

- prep rc=`1`，未生成 `.dist-info/METADATA`；wheel 阶段未执行；发布目录无该通道制品。
- 典型日志：`setuptools-scm was unable to detect version`（源码快照缺少 `.git` 且无 PKG-INFO 回退）。

### 2.4 legacy：旧入口对照保持运行

- `python setup.py --version` → rc=0，版本 `1.2.3`
- `python setup.py bdist_wheel` → rc=0，制品 `drilllegacy-1.2.3-py3-none-any.whl`
- `python -m setuptools_scm` → `1.2.3`
- 旧入口 wheel 内版本文件 `1.2.3`、运行时 import `1.2.3`，与新接入目标态一致。

### 2.5 new-good：主流前端交叉验证

- `/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/58593/workspace/release-drill/.venv/bin/python -m build --wheel --no-isolation` → rc=0，wheel `drillnew-1.2.3-py3-none-any.whl`；wheel METADATA=`1.2.3`，版本文件=`1.2.3`，import=`1.2.3`。

## 3. 发布目录有效制品

```
6684b2be78315f31      378 B  publish/legacy/MANIFEST.json
5fd9db193fcd6d5e     3140 B  publish/legacy/drilllegacy-1.2.3-py3-none-any.whl
1612a7343ace5e12      697 B  publish/legacy/setup-py-bdist/MANIFEST.json
c237e610bb42d31a     1770 B  publish/legacy/setup-py-bdist/drilllegacy-1.2.3-py3-none-any.whl
84fa652ecac9ce87      384 B  publish/new-broken/MANIFEST.json
bcdde404c9475d97     3200 B  publish/new-broken/drillmig-1.2.3-py3-none-any.whl
f42a05aad10f07b8      378 B  publish/new-good/MANIFEST.json
d7612e6eed67b6e0     3277 B  publish/new-good/drillnew-1.2.3-py3-none-any.whl
7b37a344f99d8df0      691 B  publish/new-good/python-build/MANIFEST.json
161b498b04aff557     1847 B  publish/new-good/python-build/drillnew-1.2.3-py3-none-any.whl
8afd35cce20eecb4      385 B  publish/new-stale/MANIFEST.json
6265e43eb49a85d0     3238 B  publish/new-stale/drillstale-1.2.3-py3-none-any.whl
1532571c6778d52e      669 B  publish/quarantine/new-stale/REJECTED.json
2bb9ef8ad061a280     3099 B  publish/quarantine/new-stale/drillstale-1.2.3-py3-none-any.whl
```

通道判定：

- `publish/legacy/`: `legacy/drilllegacy-1.2.3-py3-none-any.whl` (sha256 5fd9db193fcd), `legacy/setup-py-bdist/drilllegacy-1.2.3-py3-none-any.whl` (sha256 c237e610bb42) → **release-from-this-channel**
- `publish/new-good/`: `new-good/drillnew-1.2.3-py3-none-any.whl` (sha256 d7612e6eed67), `new-good/python-build/drillnew-1.2.3-py3-none-any.whl` (sha256 161b498b04af) → **release-from-this-channel**
- `publish/new-broken/`: `new-broken/drillmig-1.2.3-py3-none-any.whl` (sha256 bcdde404c947) → **release-from-this-channel**
- `publish/new-stale/`: `new-stale/drillstale-1.2.3-py3-none-any.whl` (sha256 6265e43eb49a) → **release-from-this-channel**
- 隔离区: `quarantine/new-stale/REJECTED.json`, `quarantine/new-stale/drillstale-1.2.3-py3-none-any.whl`

## 4. 切换判据（同一版本字符串不足以免检）

一个 `Version: 1.2.3` 字符串同时出现在准备目录 METADATA 和 wheel 文件名里，只证明版本推断一致；
放行新接入还必须满足以下全部条件（本演练 `drill.py` 的闸门自动检查）：

1. 准备阶段 `prepare_metadata_for_build_wheel` 成功，且保留目录中的 `*.dist-info/METADATA` 的 `Version` 等于 Git 标签规范化版本。
2. 正式 `build_wheel` / `python -m build` 退出码为 0，wheel 文件名版本与 wheel 内 `*.dist-info/METADATA` 一致。
3. 若旧入口曾用 `write_to`/`version_file` 生成 `<pkg>/_version.py`，新配置必须显式设置 `[tool.setuptools_scm].version_file`；
   并核对 wheel 内该文件的 `__version__` 等于标签版本——缺失该配置时，仓库里残留的手工版本文件会被原样打包（见 new-stale）。
4. 解包 wheel（或 `pip install` 到临时目标）后 `import <pkg>; <pkg>.__version__` 必须等于标签版本；
   元数据版本与运行时版本可能不同（new-stale 中前者 1.2.3、后者 0.9.0）。
5. 失败隔离：prep 失败、wheel 构建失败或闸门任一检查不过时，对应发布通道不得出现新制品；
   部署继续使用旧入口（legacy 通道）或上一个全绿制品，直到重试全绿并通过同一闸门。

**切换节奏建议**：先让每个项目在 CI 中并行跑新旧两条接入并比对上述 5 项；全部项目的新通道连续绿、
且 `publish/` 中保留旧入口制品作为回退，再把发布作业切到 pyproject 配置；任一项目出现本演练中的
prep 失败 / wheel 失败 / 版本文件不一致，该项目继续发旧制品，修复后重跑本演练对应场景再切换。

## 5. 复现方式

```bash
cd release-drill
python3 -m venv .venv && .venv/bin/pip install -r requirements-drill.txt
./drill.sh all            # 或 DRILL_PYTHON=/path/to/python ./drill.sh all
```

完整机器可读结果：`evidence/latest/summary.json`；逐尝试原始日志：`evidence/latest/logs/`。

