# 两种解包入口对照实验（MessagePack 遥测归档）

- 生成时间(UTC): `2026-12-08T18:54:13Z`；Python `3.12.11`；msgpack `1.2.4`，默认后端 `cmsgpack`
- 语料总量 **35.068 MiB**（上限 64 MiB），文件数 5；矩阵单元格 34（每格独立子进程）
- 内存列：`tm peak`=tracemalloc 跟踪的 Python 分配峰值(MiB)；`RSS`=子进程 ru_maxrss(MiB)；`bufcap`=解包器内部输入缓冲容量峰值(MiB，仅 C 暴露)；`live`=当前仍持有的未解析输入字节峰值(MiB)。

| 样本 | 入口 | 后端 | 读入字节 | 读次数/批次 | 交付记录 | 错误类型 | tm peak MiB | RSS MiB | bufcap MiB | live MiB |
| --- | --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| legal_large | unpackb | cmsgpack | 8.01MiB | 1 | 1 | ExtraData | 16.02 | 39.95 | - | - |
| legal_large | unpacker | cmsgpack | 8.01MiB | 2051 | 25 | ok | 16.07 | 46.67 | - | - |
| legal_large | unpackb | fallback | 8.01MiB | 1 | 1 | ExtraData | 24.10 | 47.91 | - | - |
| legal_large | unpacker | fallback | 8.01MiB | 2051 | 25 | ok | 24.33 | 49.86 | - | - |
| short_batches | unpackb | cmsgpack | 1.06MiB | 1 | 1 | ExtraData | 2.12 | 25.14 | - | - |
| short_batches | unpacker | cmsgpack | 1.06MiB | 273 | 4000 | ok | 1.20 | 25.08 | - | - |
| short_batches | unpackb | fallback | 1.06MiB | 1 | 1 | ExtraData | 3.26 | 26.91 | - | - |
| short_batches | unpacker | fallback | 1.06MiB | 273 | 4000 | ok | 0.22 | 24.14 | - | - |
| anom_value_over_cap | unpackb | cmsgpack | 24.00MiB | 1 | 1 | ExtraData | 48.01 | 71.66 | - | - |
| anom_value_over_cap | unpacker | cmsgpack | 24.00MiB | 6146 | 7 | ok | 56.17 | 102.78 | - | - |
| anom_value_over_cap | unpackb | fallback | 24.00MiB | 1 | 1 | ExtraData | 72.08 | 95.61 | - | - |
| anom_value_over_cap | unpacker | fallback | 24.00MiB | 6146 | 7 | ok | 74.89 | 97.69 | - | - |
| anom_buffer_truncated | unpackb | cmsgpack | 2.00MiB | 1 | 1 | ExtraData | 4.00 | 27.39 | - | - |
| anom_buffer_truncated | unpacker | cmsgpack | 2.00MiB | 514 | 3 | ok | 3.06 | 26.30 | - | - |
| anom_buffer_truncated | unpackb | fallback | 2.00MiB | 1 | 1 | ExtraData | 6.08 | 30.06 | - | - |
| anom_buffer_truncated | unpacker | fallback | 2.00MiB | 514 | 3 | ok | 2.34 | 27.50 | - | - |
| anom_absurd_decl | unpackb | cmsgpack | 806B | 1 | 1 | ExtraData | 0.01 | 23.77 | - | - |
| anom_absurd_decl | unpacker | cmsgpack | 806B | 1 | 3 | ValueError | 1.05 | 23.31 | - | - |
| anom_absurd_decl | unpackb | fallback | 806B | 1 | 1 | ExtraData | 0.13 | 23.84 | - | - |
| anom_absurd_decl | unpacker | fallback | 806B | 1 | 3 | ValueError | 0.13 | 23.59 | - | - |
| legal_large | budgeted | cmsgpack | 8.01MiB | feed=2050 / batches=65 | 25 (big 8MiB hash✓) | ok | 16.56 | 48.20 | 8.49 | 8.00 |
| legal_large | budgeted | fallback | 8.01MiB | feed=2050 / batches=65 | 25 (big 8MiB hash✓) | ok | 24.34 | 50.25 | 8.00 | 8.00 |
| short_batches | budgeted | cmsgpack | 1.06MiB | feed=272 / batches=9 | 4000 | ok | 2.80 | 28.52 | 0.06 | 0.00 |
| short_batches | budgeted | fallback | 1.06MiB | feed=272 / batches=9 | 4000 | ok | 2.76 | 29.00 | 0.00 | 0.00 |
| anom_value_over_cap | budgeted | cmsgpack | 4096B | feed=1 / batches=1 | 4 | RecordValueTooLarge (record_value_too_large) | 0.24 | 23.52 | 0.06 | 0.00 |
| anom_value_over_cap | budgeted | fallback | 4096B | feed=1 / batches=1 | 4 | RecordValueTooLarge (record_value_too_large) | 0.22 | 23.72 | 0.00 | 0.00 |
| anom_buffer_truncated | budgeted | cmsgpack | 2.00MiB | feed=513 / batches=17 | 3 | ArchiveTruncated (archive_truncated) | 3.36 | 27.89 | 2.12 | 2.00 |
| anom_buffer_truncated | budgeted | fallback | 2.00MiB | feed=513 / batches=17 | 3 | ArchiveTruncated (archive_truncated) | 2.47 | 28.12 | 2.00 | 2.00 |
| anom_absurd_decl | budgeted | cmsgpack | 806B | feed=1 / batches=1 | 3 | RecordValueTooLarge (record_value_too_large) | 0.11 | 23.56 | 0.06 | 0.00 |
| anom_absurd_decl | budgeted | fallback | 806B | feed=1 / batches=1 | 3 | RecordValueTooLarge (record_value_too_large) | 0.13 | 23.72 | 0.00 | 0.00 |
| legal_large | budgeted | cmsgpack | 8.01MiB | feed=32667 / batches=2042 | 25 (big 8MiB hash✓) | ok | 16.09 | 47.44 | 8.03 | 8.00 |
| legal_large | budgeted | cmsgpack | 8.01MiB | feed=2050 / batches=65 | 25 (big 8MiB hash✓) | ok | 16.56 | 47.89 | 8.49 | 8.00 |
| short_batches | budgeted | cmsgpack | 1.06MiB | feed=17351 / batches=272 | 4000 | ok | 2.75 | 28.31 | 0.06 | 0.00 |
| short_batches | budgeted | fallback | 1.06MiB | feed=272 / batches=9 | 4000 | ok | 2.76 | 28.89 | 0.00 | 0.00 |

## 错误明细（非 ok 行）

- `legal_large__unpackb__c`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `legal_large__unpackb__py`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `short_batches__unpackb__c`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `short_batches__unpackb__py`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `anom_value_over_cap__unpackb__c`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `anom_value_over_cap__unpackb__py`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `anom_buffer_truncated__unpackb__c`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `anom_buffer_truncated__unpackb__py`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `anom_absurd_decl__unpackb__c`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `anom_absurd_decl__unpacker__c`: **builtins.ValueError** — 4294967295 exceeds max_bin_len(104857600)
  - 出错前已交付 seq: [0, 1, 2]
  - 结束时缓冲中未解析字节: 65
- `anom_absurd_decl__unpackb__py`: **msgpack.exceptions.ExtraData** — unpack(b) received extra data.
  - 出错前已交付 seq: [0]
  - unpackb 异常携带的首条记录 seq: 0
- `anom_absurd_decl__unpacker__py`: **builtins.ValueError** — 4294967295 exceeds max_bin_len(104857600)
  - 出错前已交付 seq: [0, 1, 2]
  - 结束时缓冲中未解析字节: 107
- `anom_value_over_cap__budgeted__c`: **archive_budget_lab.policy.RecordValueTooLarge** — declared bin length 25165824 bytes exceeds agreed max 16777216 bytes at stream offset None; 4 earlier record(s) already delivered
  - 包装自 `builtins.ValueError`: 25165824 exceeds max_bin_len(16777216)
  - 出错前已交付 seq: [0, 1, 2, 3]
  - 结束时缓冲中未解析字节: 3051
- `anom_value_over_cap__budgeted__py`: **archive_budget_lab.policy.RecordValueTooLarge** — declared bin length 25165824 bytes exceeds agreed max 16777216 bytes at stream offset None; 4 earlier record(s) already delivered
  - 包装自 `builtins.ValueError`: 25165824 exceeds max_bin_len(16777216)
  - 出错前已交付 seq: [0, 1, 2, 3]
  - 结束时缓冲中未解析字节: 3090
- `anom_buffer_truncated__budgeted__c`: **archive_budget_lab.policy.ArchiveTruncated** — archive truncated with 2097152 unparsed byte(s) and no EOF-completed value (declared=None); 3 record(s) delivered before truncation
  - 包装自 `msgpack.exceptions.OutOfData`: No more data to unpack.
  - 出错前已交付 seq: [0, 1, 2]
  - 结束时缓冲中未解析字节: 2097152
- `anom_buffer_truncated__budgeted__py`: **archive_budget_lab.policy.ArchiveTruncated** — archive truncated with 2097199 unparsed byte(s) and no EOF-completed value (declared=None); 3 record(s) delivered before truncation
  - 包装自 `msgpack.exceptions.OutOfData`: 
  - 出错前已交付 seq: [0, 1, 2]
  - 结束时缓冲中未解析字节: 2097199
- `anom_absurd_decl__budgeted__c`: **archive_budget_lab.policy.RecordValueTooLarge** — declared bin length 4294967295 bytes exceeds agreed max 16777216 bytes at stream offset None; 3 earlier record(s) already delivered
  - 包装自 `builtins.ValueError`: 4294967295 exceeds max_bin_len(16777216)
  - 出错前已交付 seq: [0, 1, 2]
  - 结束时缓冲中未解析字节: 65
- `anom_absurd_decl__budgeted__py`: **archive_budget_lab.policy.RecordValueTooLarge** — declared bin length 4294967295 bytes exceeds agreed max 16777216 bytes at stream offset None; 3 earlier record(s) already delivered
  - 包装自 `builtins.ValueError`: 4294967295 exceeds max_bin_len(16777216)
  - 出错前已交付 seq: [0, 1, 2]
  - 结束时缓冲中未解析字节: 107

