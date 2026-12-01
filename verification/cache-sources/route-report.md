# Firefox 缓存来源路线核对报告

本报告由 `tools/verify_cache_source_cases.py` 生成，使用三个小型档案分别核对：

| 档案 | 核对场景 | 期望状态 | 记录列表 |
| --- | --- | --- | --- |
| `redirect` | prefs.js 重定向到收集根内别处的缓存 | 重定向记录单独标注；pref 来源 `found` | `https://cache.example.test/redirected-report`（1 条） |
| `empty` | `cache2/entries` 空目录 | 来源 `no_records`（确实没记录） | 空 |
| `excluded` | `--skip cache` 明确排除 | 路线全部 `omitted`；Cache 产物 `skipped` | 不解析、无缓存记录 |

另外对 `redirect` 档案把整个收集根复制到 `$TMPDIR` 下的新根目录，
用 `CacheSourceTrail.rebase` 与 `python -m pyhindsight.cache_sources recheck`
换根重查：逻辑路线与状态不变，新根下重新解析得到同一条记录。

## 实际尝试路线（API 核对）

### 档案一：重定向（redirect）

- profile: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/redirect/root/profiles/redir01.default`
- root: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/redirect/root`
- 重定向记录（与实际目录分开标注）:
  - `[preference]` `browser.cache.disk.parent_directory` @ `prefs.js`（prefs.js:3）原始值 `C:\OldWorkstation\Users\analyst\firefox-cache\redir01.default`
- 尝试路线与状态:

| # | 角色 | 状态 | 根相对逻辑路径 | 实际检查路径 | 条目/记录 | 说明 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `profile_local` | missing（缺失） | `profiles/redir01.default/cache2/entries` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/redirect/root/profiles/redir01.default/cache2/entries` |  | candidate path is absent or is not a directory |
| 2 | `pref_redirect` | found（找到且有记录） | `firefox-cache/redir01.default/cache2/entries` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/redirect/root/firefox-cache/redir01.default/cache2/entries` | 文件 1, 记录 1 |  |

- 对照记录列表:
  - `entry: CACHEENTRY-REDIRECT-000000000000000000000001` → https://cache.example.test/redirected-report (`cache`)

### 档案二：空目录（empty）

- profile: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/empty/root/profiles/empty02.default`
- root: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/empty/root`
- 尝试路线与状态:

| # | 角色 | 状态 | 根相对逻辑路径 | 实际检查路径 | 条目/记录 | 说明 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `profile_local` | no_records（目录存在但无记录） | `profiles/empty02.default/cache2/entries` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/empty/root/profiles/empty02.default/cache2/entries` | 文件 0, 记录 0 | cache2/entries directory is empty |

### 档案三：明确排除（excluded）

- profile: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/excluded/root/profiles/excl03.default`
- root: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/excluded/root`
- 排除原因: artifact 'cache' excluded by --skip/--exclude
- 尝试路线与状态:

| # | 角色 | 状态 | 根相对逻辑路径 | 实际检查路径 | 条目/记录 | 说明 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `profile_local` | omitted（按要求省略） | `profiles/excl03.default/cache2/entries` | `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/excluded/root/profiles/excl03.default/cache2/entries` |  | artifact 'cache' excluded by --skip/--exclude |

- 同档案不加排除的对照运行: 选中 `profile_local` 状态 `found`，记录 1 条 （['https://cache.example.test/excluded-report']），证明无结果确由“按要求省略”导致。

## 换根重查

- 原根: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58292/workspace/tests/fixtures/firefox_cache_sources/cases/redirect/root`
- 新根: `/tmp/claude-501/hindsight-reroot-cb00pcwf/redirect-root`
- 重解析记录: ['https://cache.example.test/redirected-report']
- 独立 CLI `recheck`: {"returncode": 0, "pref_status": "found", "pref_path": "/tmp/claude-501/hindsight-reroot-cb00pcwf/redirect-root/firefox-cache/redir01.default/cache2/entries"}

| 角色 | 逻辑路径 | 原状态 | 新根状态 |
| --- | --- | --- | --- |
| `profile_local` | `profiles/redir01.default/cache2/entries` | missing | missing（缺失） |
| `pref_redirect` | `firefox-cache/redir01.default/cache2/entries` | found | found（找到且有记录） |

## CLI 端到端清单

| 运行 | 清单关键字段 |
| --- | --- |
| `redirect` | excluded=False, artifact_status=None, selected=pref_redirect/found/records=1 |
| `empty` | excluded=False, artifact_status=None, selected=profile_local/no_records/records=0 |
| `excluded-skip` | excluded=True, artifact_status=skipped, excluded=True/artifact=skipped |
| `excluded-normal` | excluded=False, artifact_status=None, selected=profile_local/found/records=1 |

## 核对结论

- 检查项 44 个，失败 0 个。
- 三个档案分别覆盖重定向、空目录、明确排除；每次运行的实际尝试路线、重定向记录与实际目录均在 `route-results.json` 和各 `runs/*/out.cache-sources.json` 中留痕。
- 路线清单使用根相对逻辑路径，可在换根后通过 `python -m pyhindsight.cache_sources recheck <manifest> --root <新根>` 重查。
