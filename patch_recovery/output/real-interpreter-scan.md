# 真实环境身份核对扫描

- 解释器：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58270/workspace/.venv/bin/python` (3.12.11) prefix `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58270/workspace/.venv`
- 锁文件：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58270/workspace/Pipfile.lock`
- 判定计数：{"source_evidence_missing": 13, "builtin_protected": 1, "extraneous_unapproved": 1}
- 处置计数：{"hold_reapproval": 14, "keep_builtin": 1}

| 环境 | 名称 | 版本 | 来源身份 | 判定 | 处置 | 原因 |
| --- | --- | --- | --- | --- | --- | --- |
| `real-interpreter` | `pipenv` | 2026.11.0 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 目标环境中规范化名 `pipenv` 存在 2 个分发元数据实例（pipenv.egg-info；/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58270/workspace/.venv/lib/python3.12/site-p |
| `real-interpreter` | `setuptools` | 84.2.1 | 未知 sha=None | `builtin_protected` | `keep_builtin` | pipenv clean 在名称差集阶段显式忽略 BAD_PACKAGES（pipenv/utils/dependencies.py: BAD_PACKAGES；pipenv/routines/clean.py:41-45） |
| `real-interpreter` | `filelock` | 4.3.0 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 版本落后（4.3.0 -> ['4.2.4']）但缺少来源证据，无法证明旧实例身份，禁止按名称卸载 |
| `real-interpreter` | `platformdirs` | 4.14.8 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 版本落后（4.14.8 -> ['4.14.0']）但缺少来源证据，无法证明旧实例身份，禁止按名称卸载 |
| `real-interpreter` | `packaging` | 26.3 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 同名同版本但读不到 direct_url/来源证据；无法区分被吊销旧构建与合法新装实例，转人工复核 |
| `real-interpreter` | `pygments` | 2.21.0 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 同名同版本但读不到 direct_url/来源证据；无法区分被吊销旧构建与合法新装实例，转人工复核 |
| `real-interpreter` | `pipenv` | 2026.11.0 | local:file:///Users/apple/Documents/%E7%94%A8%E6%88%B7%E5%8F%8D%E9%A6%88%E9%A1%B9%E7%9B%AE/run-control/launch-20261202-0000/jobs/58270/workspace sha=None | `extraneous_unapproved` | `hold_reapproval` | 目标环境中规范化名 `pipenv` 存在 2 个分发元数据实例（pipenv.egg-info；/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58270/workspace/.venv/lib/python3.12/site-p |
| `real-interpreter` | `iniconfig` | 2.3.1 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 同名同版本但读不到 direct_url/来源证据；无法区分被吊销旧构建与合法新装实例，转人工复核 |
| `real-interpreter` | `python-discovery` | 1.9.6 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 版本落后（1.9.6 -> ['1.6.7']）但缺少来源证据，无法证明旧实例身份，禁止按名称卸载 |
| `real-interpreter` | `pluggy` | 1.7.0 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 同名同版本但读不到 direct_url/来源证据；无法区分被吊销旧构建与合法新装实例，转人工复核 |
| `real-interpreter` | `certifi` | 2026.11.20 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 版本落后（2026.11.20 -> ['2026.10.23']）但缺少来源证据，无法证明旧实例身份，禁止按名称卸载 |
| `real-interpreter` | `pytest` | 9.2.0 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 同名同版本但读不到 direct_url/来源证据；无法区分被吊销旧构建与合法新装实例，转人工复核 |
| `real-interpreter` | `mock` | 5.2.0 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 该名称不属于任何锁 section（clean 的多余包候选），但缺少可核验来源证据；按身份优先原则转人工，不按名称直接卸载 |
| `real-interpreter` | `distlib` | 0.4.4 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 同名同版本但读不到 direct_url/来源证据；无法区分被吊销旧构建与合法新装实例，转人工复核 |
| `real-interpreter` | `virtualenv` | 21.15.12 | 未知 sha=None | `source_evidence_missing` | `hold_reapproval` | 版本落后（21.15.12 -> ['21.15.1']）但缺少来源证据，无法证明旧实例身份，禁止按名称卸载 |
