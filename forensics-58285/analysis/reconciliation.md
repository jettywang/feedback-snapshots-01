# 对账表（由 scripts/verify.py 生成）

## 证据完整性

- evidence-manifest 覆盖 17 个证据文件，哈希全部一致: **True**
- 两份资料 MANIFEST 候选哈希与磁盘 wheel 一致: **True**

## 旧锁条目在各路径中的命运

| 旧锁条目 | 旧锁哈希前12 | R1 残缺T0重放 | R1b 完整T0重放 | R2 锁反馈 | R3a-BT(T1) | R3a-LG(T1) | R3b 干净当前 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `small-fake-a==0.2` | `33e1acdca3b9` | 版本漂移→ 0.1 | small-fake-a==0.2 `33e1acdca3b9` | exit=1 失败 | exit=1 HashMismatch | small-fake-a==0.2 `33e1acdca3b9` | small-fake-a==0.2 `0be14b770130` |
| `small-fake-b==0.2` | `dc59b72902c4` | small-fake-b==0.2 `dc59b72902c4` | small-fake-b==0.2 `dc59b72902c4` | exit=1 失败 | exit=1 HashMismatch | small-fake-b==0.2 `dc59b72902c4` | — |
| `small-fake-with-unpinned-deps==0.1` | `c5e79b7d1d7c` | small-fake-with-unpinned-deps==0.1 `c5e79b7d1d7c` | small-fake-with-unpinned-deps==0.1 `c5e79b7d1d7c` | exit=1 失败 | exit=1 HashMismatch | small-fake-with-unpinned-deps==0.1 `c5e79b7d1d7c` | small-fake-with-unpinned-deps==0.1 `c5e79b7d1d7c` |

## 哈希对照明细（锁内哈希 vs 运行索引中的实际 wheel）

| 运行 | 包 | 版本 | 锁内哈希前16 | wheel | 实际 sha256 前16 | 结论 |
| --- | --- | --- | --- | --- | --- | --- |
| R1-replay-t0-saved | small-fake-a | 0.1 | `5e6071ee6e4c59e0` | `small_fake_a-0.1-py2.py3-none-any.whl` | `5e6071ee6e4c59e0` | **MATCH** |
| R1-replay-t0-saved | small-fake-b | 0.2 | `dc59b72902c44bf4` | `small_fake_b-0.2-py2.py3-none-any.whl` | `dc59b72902c44bf4` | **MATCH** |
| R1-replay-t0-saved | small-fake-with-unpinned-deps | 0.1 | `c5e79b7d1d7c9c94` | `small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl` | `c5e79b7d1d7c9c94` | **MATCH** |
| R1b-replay-t0-full | small-fake-a | 0.2 | `33e1acdca3b9162e` | `small_fake_a-0.2-py2.py3-none-any.whl` | `33e1acdca3b9162e` | **MATCH** |
| R1b-replay-t0-full | small-fake-b | 0.2 | `dc59b72902c44bf4` | `small_fake_b-0.2-py2.py3-none-any.whl` | `dc59b72902c44bf4` | **MATCH** |
| R1b-replay-t0-full | small-fake-with-unpinned-deps | 0.1 | `c5e79b7d1d7c9c94` | `small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl` | `c5e79b7d1d7c9c94` | **MATCH** |
| R2-lockfeedback-t0 | small-fake-a | 0.2 | `33e1acdca3b9162e` | `—` | `—` | **NO-CANDIDATE-IN-INDEX** |
| R2-lockfeedback-t0 | small-fake-b | 0.2 | `dc59b72902c44bf4` | `small_fake_b-0.2-py2.py3-none-any.whl` | `dc59b72902c44bf4` | **MATCH** |
| R2-lockfeedback-t0 | small-fake-with-unpinned-deps | 0.1 | `c5e79b7d1d7c9c94` | `small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl` | `c5e79b7d1d7c9c94` | **MATCH** |
| R3a-naive-bt-t1 | small-fake-a | 0.2 | `33e1acdca3b9162e` | `small_fake_a-0.2-py2.py3-none-any.whl` | `0be14b770130a0cd` | **HASH-MISMATCH** |
| R3a-naive-bt-t1 | small-fake-b | 0.2 | `dc59b72902c44bf4` | `small_fake_b-0.2-py2.py3-none-any.whl` | `dc59b72902c44bf4` | **MATCH** |
| R3a-naive-bt-t1 | small-fake-with-unpinned-deps | 0.1 | `c5e79b7d1d7c9c94` | `small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl` | `c5e79b7d1d7c9c94` | **MATCH** |
| R3a-naive-lg-t1 | small-fake-a | 0.2 | `33e1acdca3b9162e` | `small_fake_a-0.2-py2.py3-none-any.whl` | `0be14b770130a0cd` | **HASH-MISMATCH** |
| R3a-naive-lg-t1 | small-fake-b | 0.2 | `dc59b72902c44bf4` | `small_fake_b-0.2-py2.py3-none-any.whl` | `dc59b72902c44bf4` | **MATCH** |
| R3a-naive-lg-t1 | small-fake-with-unpinned-deps | 0.1 | `c5e79b7d1d7c9c94` | `small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl` | `c5e79b7d1d7c9c94` | **MATCH** |
| R3b-fresh-current-t1 | small-fake-a | 0.2 | `0be14b770130a0cd` | `small_fake_a-0.2-py2.py3-none-any.whl` | `0be14b770130a0cd` | **MATCH** |
| R3b-fresh-current-t1 | small-fake-b | 0.3 | `04f6f0564a327045` | `small_fake_b-0.3-py2.py3-none-any.whl` | `04f6f0564a327045` | **MATCH** |
| R3b-fresh-current-t1 | small-fake-with-unpinned-deps | 0.1 | `c5e79b7d1d7c9c94` | `small_fake_with_unpinned_deps-0.1-py2.py3-none-any.whl` | `c5e79b7d1d7c9c94` | **MATCH** |

## 缓存边 vs wheel METADATA 对照

### R1-replay-t0-saved

| 缓存文件 | 包 | 版本 | 缓存依赖名 | METADATA 依赖名 | 一致 |
| --- | --- | --- | --- | --- | --- |
| `depcache-cp3.12.json` | small-fake-a | 0.1 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-b | 0.1 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-b | 0.2 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-with-unpinned-deps | 0.1 | small-fake-a, small-fake-b | small-fake-a, small-fake-b | ✅ |
| `depcache.after.json` | small-fake-a | 0.1 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-b | 0.1 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-b | 0.2 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-with-unpinned-deps | 0.1 | small-fake-a, small-fake-b | small-fake-a, small-fake-b | ✅ |

### R1b-replay-t0-full

| 缓存文件 | 包 | 版本 | 缓存依赖名 | METADATA 依赖名 | 一致 |
| --- | --- | --- | --- | --- | --- |
| `depcache-cp3.12.json` | small-fake-a | 0.1 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-a | 0.2 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-b | 0.1 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-b | 0.2 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-with-unpinned-deps | 0.1 | small-fake-a, small-fake-b | small-fake-a, small-fake-b | ✅ |
| `depcache.after.json` | small-fake-a | 0.1 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-a | 0.2 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-b | 0.1 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-b | 0.2 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-with-unpinned-deps | 0.1 | small-fake-a, small-fake-b | small-fake-a, small-fake-b | ✅ |

### R2-lockfeedback-t0

| 缓存文件 | 包 | 版本 | 缓存依赖名 | METADATA 依赖名 | 一致 |
| --- | --- | --- | --- | --- | --- |
| `depcache-cp3.12.json` | small-fake-a | 0.1 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-b | 0.1 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-b | 0.2 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-with-unpinned-deps | 0.1 | small-fake-a, small-fake-b | small-fake-a, small-fake-b | ✅ |
| `depcache.after.json` | small-fake-a | 0.1 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-b | 0.1 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-b | 0.2 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-with-unpinned-deps | 0.1 | small-fake-a, small-fake-b | small-fake-a, small-fake-b | ✅ |

### R3a-naive-lg-t1

| 缓存文件 | 包 | 版本 | 缓存依赖名 | METADATA 依赖名 | 一致 |
| --- | --- | --- | --- | --- | --- |
| `depcache-cp3.12.json` | small-fake-a | 0.2 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-b | 0.2 | ∅ | ∅ | ✅ |
| `depcache-cp3.12.json` | small-fake-with-unpinned-deps | 0.1 | small-fake-a, small-fake-b | small-fake-a, small-fake-b | ✅ |
| `depcache.after.json` | small-fake-a | 0.2 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-b | 0.2 | ∅ | ∅ | ✅ |
| `depcache.after.json` | small-fake-with-unpinned-deps | 0.1 | small-fake-a, small-fake-b | small-fake-a, small-fake-b | ✅ |

## 幽灵路径归因（small-fake-a==0.2）

- 旧锁记录哈希: `33e1acdca3b9162e002cedb0e58b350d731d1ed3f53a6b22e0a628bca7c7c6ed`
- 种子夹具原始 a-0.2 sha256: `33e1acdca3b9162e002cedb0e58b350d731d1ed3f53a6b22e0a628bca7c7c6ed` （与旧锁一致: **True**）
- T0 找回候选索引含 a-0.2: **False**；保存缓存含 a/0.2 分支: **False**
- T1 重建 a-0.2 sha256: `0be14b770130a0cdbb745ad7462652691ed1d192c02377a027c8ecd8429e817b`（与旧锁一致: **False**）

