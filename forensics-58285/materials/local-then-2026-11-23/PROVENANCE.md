# 本地资料来源说明 — 资料一 · 旧时点（锁生成前后留存的本地候选与依赖缓存）

- material_id: `local-then-2026-11-23`
- 时点: 2026-11-23 (seed/batch date; forensic T0)
- 构建脚本: `forensics-58285/scripts/prepare.py`
- 候选来源: pip-tools 种子提交 `22ce1e70d32d61eaa16cd6a2bc650976b6380204` 内的测试夹具 `tests/test_data/minimal_wheels/`（git 跟踪，随工作区保留）。
- 所有 wheel 的 sha256、大小与来源逐条记录在同目录 `MANIFEST.json`，可独立对照。

| 文件 | 包/版本 | sha256 | 来源/角色 |
| --- | --- | --- | --- |
| `small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl` | small-fake-with-unpinned-deps==0.1 | `c5e79b7d1d7c9c942948c0bdc618d2caf25c6f7621c20698381d1838a1ee6e28` | root input dependency；pip-tools seed commit fixture: tests/test_data/minimal_wheels/small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl @ 22ce1e70d32d |
| `small_fake_a-0.1-py2.py3-none-any.whl` | small-fake-a==0.1 | `5e6071ee6e4c59e0d0408d366fe9b66781d2cf01be9a6e19a2433bb3c5336330` | highest surviving small-fake-a at recovery；pip-tools seed commit fixture: tests/test_data/minimal_wheels/small_fake_a-0.1-py2.py3-none-any.whl @ 22ce1e70d32d |
| `small_fake_b-0.1-py2.py3-none-any.whl` | small-fake-b==0.1 | `acdba8f8b8a816213c30d5310c3fe296c0107b16ed452062f7f994a5672e3b3f` | transitive dependency candidate；pip-tools seed commit fixture: tests/test_data/minimal_wheels/small_fake_b-0.1-py2.py3-none-any.whl @ 22ce1e70d32d |
| `small_fake_b-0.2-py2.py3-none-any.whl` | small-fake-b==0.2 | `dc59b72902c44bf4d1b5679310edfe4a7a4db03e3c7b2cd120a82953419ebd3c` | locked small-fake-b==0.2 candidate；pip-tools seed commit fixture: tests/test_data/minimal_wheels/small_fake_b-0.2-py2.py3-none-any.whl @ 22ce1e70d32d |

> 说明: 这是事故中实际找回的已保存候选归档：包含根包与 small-fake-a==0.1、small-fake-b==0.1/0.2，共 4 个 wheel。

> 说明: 旧锁 `case/requirements.old.lock` 还记录了 `small-fake-a==0.2` （hash 33e1acd…），但该候选 wheel 不在本归档内，保存的 depcache 也没有 `small-fake-a/0.2` 分支 —— 该旧路径在本资料边界内只能由旧锁文本作证。

> 说明: depcache 文件格式与 piptools.cache.DependencyCache 写出的 depcache-cp3.12.json 完全一致（__format__=1）。
