# 本地资料来源说明 — 资料二 · 当前时点（重跑时的漂移后本地索引）

- material_id: `local-now-2026-12-02`
- 时点: 2026-12-02 (run date; forensic T1)
- 构建脚本: `forensics-58285/scripts/prepare.py`
- 候选来源: pip-tools 种子提交 `22ce1e70d32d61eaa16cd6a2bc650976b6380204` 内的测试夹具 `tests/test_data/minimal_wheels/`（git 跟踪，随工作区保留）。
- 所有 wheel 的 sha256、大小与来源逐条记录在同目录 `MANIFEST.json`，可独立对照。

| 文件 | 包/版本 | sha256 | 来源/角色 |
| --- | --- | --- | --- |
| `small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl` | small-fake-with-unpinned-deps==0.1 | `c5e79b7d1d7c9c942948c0bdc618d2caf25c6f7621c20698381d1838a1ee6e28` | root input dependency (unchanged bytes)；pip-tools seed commit fixture: tests/test_data/minimal_wheels/small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl @ 22ce1e70d32d |
| `small_fake_a-0.1-py2.py3-none-any.whl` | small-fake-a==0.1 | `5e6071ee6e4c59e0d0408d366fe9b66781d2cf01be9a6e19a2433bb3c5336330` | small-fake-a==0.1 (unchanged bytes)；pip-tools seed commit fixture: tests/test_data/minimal_wheels/small_fake_a-0.1-py2.py3-none-any.whl @ 22ce1e70d32d |
| `small_fake_b-0.1-py2.py3-none-any.whl` | small-fake-b==0.1 | `acdba8f8b8a816213c30d5310c3fe296c0107b16ed452062f7f994a5672e3b3f` | small-fake-b==0.1 (unchanged bytes)；pip-tools seed commit fixture: tests/test_data/minimal_wheels/small_fake_b-0.1-py2.py3-none-any.whl @ 22ce1e70d32d |
| `small_fake_b-0.2-py2.py3-none-any.whl` | small-fake-b==0.2 | `dc59b72902c44bf4d1b5679310edfe4a7a4db03e3c7b2cd120a82953419ebd3c` | small-fake-b==0.2 (unchanged bytes)；pip-tools seed commit fixture: tests/test_data/minimal_wheels/small_fake_b-0.2-py2.py3-none-any.whl @ 22ce1e70d32d |
| `small_fake_a-0.2-py2.py3-none-any.whl` | small-fake-a==0.2 | `0be14b770130a0cdbb745ad7462652691ed1d192c02377a027c8ecd8429e817b` | drifted replacement artifact for the locked small-fake-a==0.2 branch；rebuilt from seed fixture tests/test_data/minimal_wheels/small_fake_a-0.2-py2.py3-none-any.whl @ 22ce1e70d32d by scripts/prepare.py (added DRIFT.txt; same name/version) |
| `small_fake_b-0.3-py2.py3-none-any.whl` | small-fake-b==0.3 | `04f6f0564a327045d697f8796fb75df16ee6499460599760faf027954eb4bbdf` | newer small-fake-b==0.3 candidate appeared；pip-tools seed commit fixture: tests/test_data/minimal_wheels/small_fake_b-0.3-py2.py3-none-any.whl @ 22ce1e70d32d |

> 说明: 与资料一共有的 4 个 wheel 字节完全一致（sha256 相同，见两份 MANIFEST.json）。

> 说明: `small_fake_a-0.2-...whl` 是用种子夹具原始 a-0.2 重建的同名同版本替换件，sha256=0be14b770130a0cdbb745ad7462652691ed1d192c02377a027c8ecd8429e817b，与旧锁记录的 33e1acd… 不同：模拟索引上已锁候选被替换/重新构建。

> 说明: 新增 `small-fake-b==0.3`，直接重跑（尤其 --upgrade）会选到它 —— 属于重跑才出现的事实。
