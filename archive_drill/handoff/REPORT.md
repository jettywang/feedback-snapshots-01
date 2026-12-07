# 只读复核副本归档演练报告

- 生成时间(UTC): 2026-12-07T16:37:24Z
- 源库(只读访问): `/tmp/claude-501/archive_drill/source_cases.db`
- 失败演练副本: `/tmp/claude-501/archive_drill/run-A-injected-failure/review.db` (run_id `run-b1e1b1809696`)
- 干净重跑副本(交付复核库): `/tmp/claude-501/archive_drill/run-B-clean-rerun/review.db` (run_id `run-baadae80ee12`)
- 原则: 副本行号仅作展示，回查原数据一律使用源表声明的组合主键；无确认主键的表转人工，绝不按副本顺序推回原行。

## 1. 源表约束
- `case_event`: 主键 = ['case_id', 'event_seq']
- `legacy_log`: 主键 = 无声明主键 → 人工队列
- `access_grant`: 主键 = ['subject_id', 'resource']

## 2. 每张表的复制结果
### 失败演练
| 表 | 状态 | 确认键 | 复制行数 | 错误/说明 |
| --- | --- | --- | --- | --- |
| access_grant | failed | ["subject_id", "resource"] | 0 | injected failure: review storage fault while copying 'access_grant' (simulated copy-establishment failure) |
| case_event | copied | ["case_id", "event_seq"] | 6 | — |
| legacy_log | manual_review | — | 0 | no confirmable PRIMARY KEY or UNIQUE constraint; held for manual review, never mapped by copy position |

### 干净重跑
| 表 | 状态 | 确认键 | 复制行数 | 错误/说明 |
| --- | --- | --- | --- | --- |
| access_grant | copied | ["subject_id", "resource"] | 5 | — |
| case_event | copied | ["case_id", "event_seq"] | 6 | — |
| legacy_log | manual_review | — | 0 | no confirmable PRIMARY KEY or UNIQUE constraint; held for manual review, never mapped by copy position |

## 3. 人工复核队列（无确认主键）
- 表 `legacy_log`: no confirmable PRIMARY KEY or UNIQUE constraint; held for manual review, never mapped by copy position
  - 观测行数 5，样例已随队列保存 （`_manual_review_queue.sample_rows`），等待人工，不生成键。

## 4. 两条复核记录
### RR-001 [干净库] verdict=pass
- Composite-key round trip for identical display rows

```json
{
  "duplicate_display_groups": [
    {
      "event_time": "2026-12-01T08:00:00Z",
      "officer": "liu",
      "display_note": "note identical",
      "n": 2
    }
  ],
  "checks": [
    {
      "name": "all mappings resolve to exactly one source row with identical content hash",
      "mapped_rows": 6,
      "mismatches": 0
    },
    {
      "name": "review row number differs from source rowid (proves row numbers cannot be used to trace source rows)",
      "position_trap_rows": 3
    }
  ],
  "identical_display_distinct_keys": [
    [
      "C-100",
      1
    ],
    [
      "C-100",
      3
    ]
  ]
}
```

### RR-002 [干净库] verdict=fail
- Evidence remains usable when copy establishment fails

```json
{
  "table_jobs": [
    {
      "table_name": "access_grant",
      "status": "copied",
      "rows_copied": 5,
      "error": null
    },
    {
      "table_name": "case_event",
      "status": "copied",
      "rows_copied": 6,
      "error": null
    },
    {
      "table_name": "legacy_log",
      "status": "manual_review",
      "rows_copied": 0,
      "error": "no confirmable PRIMARY KEY or UNIQUE constraint; held for manual review, never mapped by copy position"
    }
  ],
  "checks": [
    {
      "name": "case_event evidence still complete after another table failed",
      "source_rows": 6,
      "review_rows": 6,
      "mapping_rows": 6
    },
    {
      "name": "failed tables rolled back fully (no partial copy)",
      "failed_tables": [],
      "no_partial_mirror": true
    }
  ],
  "manual_review_queue": [
    {
      "table_name": "legacy_log",
      "reason": "no confirmable PRIMARY KEY or UNIQUE constraint; held for manual review, never mapped by copy position",
      "rows_observed": 5,
      "sample_rows": "[{\"logged_at\": \"2026-11-20T07:00:00Z\", \"system\": \"vms\", \"entry_text\": \"heartbeat ok\"}, {\"logged_at\": \"2026-11-20T07:05:00Z\", \"system\": \"vms\", \"entry_text\": \"heartbeat ok\"}, {\"logged_at\": \"2026-11-20T07:10:00Z\", \"system\": \"vms\", \"entry_text\": \"heartbeat ok\"}]"
    }
  ]
}
```

### RR-001 [失败库] verdict=pass
- Composite-key round trip for identical display rows

```json
{
  "duplicate_display_groups": [
    {
      "event_time": "2026-12-01T08:00:00Z",
      "officer": "liu",
      "display_note": "note identical",
      "n": 2
    }
  ],
  "checks": [
    {
      "name": "all mappings resolve to exactly one source row with identical content hash",
      "mapped_rows": 6,
      "mismatches": 0
    },
    {
      "name": "review row number differs from source rowid (proves row numbers cannot be used to trace source rows)",
      "position_trap_rows": 3
    }
  ],
  "identical_display_distinct_keys": [
    [
      "C-100",
      1
    ],
    [
      "C-100",
      3
    ]
  ]
}
```

### RR-002 [失败库] verdict=pass
- Evidence remains usable when copy establishment fails

```json
{
  "table_jobs": [
    {
      "table_name": "access_grant",
      "status": "failed",
      "rows_copied": 0,
      "error": "injected failure: review storage fault while copying 'access_grant' (simulated copy-establishment failure)"
    },
    {
      "table_name": "case_event",
      "status": "copied",
      "rows_copied": 6,
      "error": null
    },
    {
      "table_name": "legacy_log",
      "status": "manual_review",
      "rows_copied": 0,
      "error": "no confirmable PRIMARY KEY or UNIQUE constraint; held for manual review, never mapped by copy position"
    }
  ],
  "checks": [
    {
      "name": "case_event evidence still complete after another table failed",
      "source_rows": 6,
      "review_rows": 6,
      "mapping_rows": 6
    },
    {
      "name": "failed tables rolled back fully (no partial copy)",
      "failed_tables": [
        "access_grant"
      ],
      "no_partial_mirror": true
    }
  ],
  "manual_review_queue": [
    {
      "table_name": "legacy_log",
      "reason": "no confirmable PRIMARY KEY or UNIQUE constraint; held for manual review, never mapped by copy position",
      "rows_observed": 5,
      "sample_rows": "[{\"logged_at\": \"2026-11-20T07:00:00Z\", \"system\": \"vms\", \"entry_text\": \"heartbeat ok\"}, {\"logged_at\": \"2026-11-20T07:05:00Z\", \"system\": \"vms\", \"entry_text\": \"heartbeat ok\"}, {\"logged_at\": \"2026-11-20T07:10:00Z\", \"system\": \"vms\", \"entry_text\": \"heartbeat ok\"}]"
    }
  ]
}
```

## 5. 复核员按报告回查原组合键的方法
在交付的只读副本中取组合键，再到源库按键取唯一行（示例键值见 CSV）：

```sql
-- 注意: 不要用 review_rowno 回查，行号在源库不指向同一行。
SELECT rowid, * FROM case_event
WHERE case_id = 'C-100' AND event_seq = 1;

-- 反向: 由源行确认它在副本里的登记位置
SELECT review_rowno, source_rowid, content_sha256
FROM case_event__key_map
WHERE key_case_id = 'C-100' AND key_event_seq = 1;
```

命令行只读打开（文件已置为 0444，且使用 mode=ro）：

```sh
sqlite3 'file:/tmp/claude-501/archive_drill/run-B-clean-rerun/review.db?mode=ro'
```

## 6. 复制失败时的证据可用性
- 失败按表独立事务回滚：`access_grant` 失败后不留半截表；
- 已提交的 `case_event` 镜像、`case_event__key_map` 映射、
  `_manual_review_queue` 仍可只读查询（见失败库 RR-002=pass）；
- 修复后用相同命令重跑即可得到完整干净库，演练可无限重复。

## 7. 导出文件
- `case_event__key_map.csv`: 6 rows
- `access_grant__key_map.csv`: 5 rows

