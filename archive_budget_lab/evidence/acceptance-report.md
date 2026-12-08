# 验收判据核对（自动生成）

总体结论：**ACCEPTANCE PASS** （22/22 项检查通过）

| 检查 | 结果 | 实测 |
| --- | --- | --- |
| `corpus_total_within_64_mib` 测试文件总量 ≤ 64 MiB | ✅ PASS | corpus total=36771750 bytes (35.068 MiB), ceiling=64 MiB; 5 sample files |
| `corpus_files_present` 五份合成样本均已落盘且带 SHA-256 清单 | ✅ PASS | missing=none; manifest=archive_budget_lab/samples/MANIFEST.json |
| `matrix_workers_healthy` 34 个对照单元格的测量子进程全部正常返回 | ✅ PASS | cases=34, failed=none |
| `legal_large_c_delivered_complete` 合法 8 MiB 大值经短读分批完整接收，序号与 SHA-256 一致 | ✅ PASS | delivered=25/25, seqs_match=True, big_hash_match=True, bytes_fed=8395281 |
| `legal_large_c_extra_memory_under_20mib` 合法流（默认 C 解包入口 + 双预算）额外内存上限 20 MiB | ✅ PASS | tracemalloc_peak=16.559 MiB (gate 20); input buffer capacity peak=8.494 MiB; live input peak=8.001 MiB |
| `legal_large_c_tiny_chunks_under_20mib` 257 字节极短读压力下合法流仍完整且内存 ≤ 20 MiB | ✅ PASS | chunk=257, delivered=25, hash=True, tm_peak=16.095 MiB, cap_peak=8.031 MiB |
| `legal_large_c_slow_batch_ok` 批间慢回调不影响完整性与内存边界 | ✅ PASS | delivered=25, hash=True, slow_slept=0.13s, tm_peak=16.559 MiB |
| `legal_large_py_budget_semantics_and_buffer` 纯 Python 后端同样完整接收合法大值，输入缓冲峰值 ≤ 20 MiB | ✅ PASS | delivered=25, hash=True, buffer_capacity_peak=8.001 MiB; end-to-end tracemalloc peak=24.339 MiB (fallback decodes bin via slice+bytes copies, reported for comparison) |
| `short_batches_c_all_delivered` 4000 条短记录（5 批）按序全部交付（4096B 段） | ✅ PASS | delivered=4000/4000, order_match=True, bytes_read/fed=1110416 |
| `short_batches_c_chunk64_all_delivered` 64B 极短段 + 64 块/批调度下 4000 条全部按序交付 | ✅ PASS | delivered=4000/4000, order_match=True, bytes_read/fed=1110416 |
| `short_batches_py_all_delivered` 纯 Python 后端 4000 条短记录全部按序交付 | ✅ PASS | delivered=4000/4000, order_match=True, bytes_read/fed=1110416 |
| `short_batches_stock_unpacker_delivers_all` 对照：原生 Unpacker 流式入口同样交付全部短记录 | ✅ PASS | delivered=4000/4000, order_match=True, bytes_read/fed=1110416 |
| `overcap_budgeted_c_explicit_early_reject` 超约定 24 MiB 记录在 c 后端报明确值长度错误，且仅读入首个分段、已交付的 4 条小值不丢失 | ✅ PASS | error=archive_budget_lab.policy.RecordValueTooLarge declared=25165824 limit=16777216; prefix_seqs=[0, 1, 2, 3]; bytes_read/fed=4096; msg='declared bin length 25165824 bytes exceeds agreed max 16777216 bytes at stream offset None; 4 earlier record(s) already ' |
| `overcap_budgeted_py_explicit_early_reject` 超约定 24 MiB 记录在 py 后端报明确值长度错误，且仅读入首个分段、已交付的 4 条小值不丢失 | ✅ PASS | error=archive_budget_lab.policy.RecordValueTooLarge declared=25165824 limit=16777216; prefix_seqs=[0, 1, 2, 3]; bytes_read/fed=4096; msg='declared bin length 25165824 bytes exceeds agreed max 16777216 bytes at stream offset None; 4 earlier record(s) already ' |
| `contrast_stock_unpacker_default_accepts_overcap` 对照红证据：原生 Unpacker 默认 100 MiB 上限会照常收下 24 MiB 越约定记录 | ✅ PASS | C: delivered=7 seqs=[0, 1, 2, 3, 4, 5, 6], tm_peak=56.168 MiB; PY: delivered=7, tm_peak=74.889 MiB (未配置约定预算时，值长度边界不生效) |
| `truncated_budgeted_c_explicit_eof_error` 声明 12 MiB（约定内）但仅到 2 MiB 即 EOF：c 后端明确报截断，不挂起、不静默结束，3 条前缀小值已交付 | ✅ PASS | error=archive_budget_lab.policy.ArchiveTruncated pending=2097152B; prefix_seqs=[0, 1, 2]; msg='archive truncated with 2097152 unparsed byte(s) and no EOF-completed value (declared=None); 3 record(s) delivered before truncation' |
| `truncated_budgeted_py_explicit_eof_error` 声明 12 MiB（约定内）但仅到 2 MiB 即 EOF：py 后端明确报截断，不挂起、不静默结束，3 条前缀小值已交付 | ✅ PASS | error=archive_budget_lab.policy.ArchiveTruncated pending=2097199B; prefix_seqs=[0, 1, 2]; msg='archive truncated with 2097199 unparsed byte(s) and no EOF-completed value (declared=None); 3 record(s) delivered before truncation' |
| `contrast_stock_unpacker_silent_truncation` 对照红证据：原生 Unpacker 迭代遇截断流静默 StopIteration，结束时仍有未解析字节（需接收器显式 finish 判定） | ✅ PASS | iteration_ended=exhausted, delivered_seqs=[0, 1, 2], pending_at_end=2097152B (PY row pending=2097199B) |
| `absurd_decl_budgeted_c_rejected_at_header` 0xFFFFFFFF（4 GiB-1）畸形声明在 c 后端于头部被拒，不触发巨量分配 | ✅ PASS | declared=4294967295 error=RecordValueTooLarge, prefix_seqs=[0, 1, 2], bytes_read=806 |
| `absurd_decl_budgeted_py_rejected_at_header` 0xFFFFFFFF（4 GiB-1）畸形声明在 py 后端于头部被拒，不触发巨量分配 | ✅ PASS | declared=4294967295 error=RecordValueTooLarge, prefix_seqs=[0, 1, 2], bytes_read=806 |
| `contrast_unpackb_extra_data_on_archive_streams` 对照：两份后端的 unpackb 一次性入口对所有多记录归档均抛 ExtraData（只解出第一条记录，无法逐条交付） | ✅ PASS | unpackb cells=10, ExtraData cells=10; 示例 msgpack.exceptions.ExtraData: unpack(b) received extra data. |
| `library_c_backend_early_length_check_parity` msgpack C 解包器已在头部解码声明长度时即拒绝越界（与 fallback 一致），不再等整值缓冲完才报错 | ✅ PASS | C stock Unpacker absurd: builtins.ValueError '4294967295 exceeds max_bin_len(104857600)'; PY: builtins.ValueError |

## 关键内存/读入字节数据（预算化接收路径）

| 单元格 | 读入/喂入字节 | tm peak MiB | 缓冲容量峰值 MiB | 活输入峰值 MiB | RSS MiB | 错误 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `legal_large__budgeted__c` | 8.01 MiB | 16.559 | 8.494 | 8.001 | 48.203 | ok |
| `legal_large__budgeted__py` | 8.01 MiB | 24.339 | 8.001 | 8.001 | 50.25 | ok |
| `legal_large__budgeted__c__chunk257` | 8.01 MiB | 16.095 | 8.031 | 8.0 | 47.438 | ok |
| `legal_large__budgeted__c__slow_batch` | 8.01 MiB | 16.559 | 8.494 | 8.001 | 47.891 | ok |
| `short_batches__budgeted__c` | 1.06 MiB | 2.797 | 0.062 | 0.004 | 28.516 | ok |
| `anom_value_over_cap__budgeted__c` | 4096 | 0.241 | 0.062 | 0.004 | 23.516 | record_value_too_large |
| `anom_value_over_cap__budgeted__py` | 4096 | 0.219 | 0.004 | 0.004 | 23.719 | record_value_too_large |
| `anom_buffer_truncated__budgeted__c` | 2.00 MiB | 3.36 | 2.124 | 2.0 | 27.891 | archive_truncated |
| `anom_buffer_truncated__budgeted__py` | 2.00 MiB | 2.466 | 2.0 | 2.0 | 28.125 | archive_truncated |
| `anom_absurd_decl__budgeted__c` | 806 | 0.113 | 0.062 | 0.001 | 23.562 | record_value_too_large |
| `anom_absurd_decl__budgeted__py` | 806 | 0.127 | 0.001 | 0.001 | 23.719 | record_value_too_large |
| `legal_large__unpackb__c` | 8.01 MiB | 16.016 | - | - | 39.953 | ok |
| `legal_large__unpacker__c` | 8.01 MiB | 16.071 | - | - | 46.672 | ok |
| `anom_value_over_cap__unpackb__c` | 24.00 MiB | 48.006 | - | - | 71.656 | ok |
| `anom_value_over_cap__unpacker__c` | 24.00 MiB | 56.168 | - | - | 102.781 | ok |
| `anom_buffer_truncated__unpacker__c` | 2.00 MiB | 3.056 | - | - | 26.297 | ok |

