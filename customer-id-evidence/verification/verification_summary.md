# 验证报告

- 检查总数: 51
- 通过: 50
- 硬性失败: 0
- 软警告(可选交叉检查): 1

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| formatter_selftest_all_pass | PASS | {"passed": 7, "failures": 0} |
| three_fixtures_present | PASS | {"workbook_a": "fixtures/customer_ids_a.xls", "workbook_b": "fixtures/customer_ids_b.xls", "workbook_a_mutated_one_format": "fixtures/customer_ids_a_mutated_one_format.xls"} |
| ole_magic_workbook_a | PASS | d0cf11e0a1b11ae1 |
| ole_magic_workbook_b | PASS | d0cf11e0a1b11ae1 |
| ole_magic_workbook_a_mutated_one_format | PASS | d0cf11e0a1b11ae1 |
| same_index_164_different_zero_padding | PASS | {"format_key": 164, "definition_in_workbook_a": "00000", "definition_in_workbook_b": "000000", "different_definitions": true} |
| same_index_165_different_prefix_definitions | PASS | {"format_key": 165, "definition_in_workbook_a": "\"CUST-\"00000", "definition_in_workbook_b": "\"B-\"000000", "different_definitions": true} |
| A_A2_text_00123 | PASS | {"xlrd_ctype_name": "TEXT", "raw_value_repr": "'00123'", "display_confirmed": "00123", "workbook_format_key": 49, "workbook_format_str": "@"} |
| A_A3_number_123_pad5_recomputes_00123 | PASS | {"xlrd_ctype_name": "NUMBER", "raw_value_repr": "123.0", "workbook_format_key": 164, "workbook_format_str": "00000", "display_confirmed": "00123", "display_status": "confirmed_recomputed_from_workbook_format"} |
| A_display_00123_collision_text_vs_number | PASS | {"A2_fp": "a2a1768530ebd23f", "A3_fp": "71a3606ad05ee2b5"} |
| A_prefix_format_A5_vs_text_A6 | PASS | {"A5": "CUST-00123", "A6": "CUST-00123"} |
| A_pad42_collision_A7_A8 | PASS | {"A7": "'00042'", "A8": "42.0"} |
| B_A2_text_000123_vs_A3_number_pad6 | PASS | {"A2": "000123", "A3": "000123"} |
| cross_file_same_display_00123_distinct_sources | PASS | {"A_A2": "workbook_a!A2 text", "A_A3": "workbook_a!A3 number+fmt164(00000)", "B_A4": "workbook_b!A4 text"} |
| per_file_collision_workbook_a_00042_unique_sources | PASS | {"display": "00042", "members": ["A7", "A8"], "fingerprints": 2} |
| per_file_collision_workbook_a_00123_unique_sources | PASS | {"display": "00123", "members": ["A2", "A3"], "fingerprints": 2} |
| per_file_collision_workbook_a_CUST-00123_unique_sources | PASS | {"display": "CUST-00123", "members": ["A5", "A6"], "fingerprints": 2} |
| all_source_fingerprints_unique_workbook_a | PASS | {"rows": 16, "unique": 16} |
| per_file_collision_workbook_b_000042_unique_sources | PASS | {"display": "000042", "members": ["A5", "A6"], "fingerprints": 2} |
| per_file_collision_workbook_b_000123_unique_sources | PASS | {"display": "000123", "members": ["A2", "A3"], "fingerprints": 2} |
| per_file_collision_workbook_b_B-000789_unique_sources | PASS | {"display": "B-000789", "members": ["A7", "A8"], "fingerprints": 2} |
| all_source_fingerprints_unique_workbook_b | PASS | {"rows": 16, "unique": 16} |
| per_file_collision_workbook_a_mutated_one_format_00042_unique_sources | PASS | {"display": "00042", "members": ["A7", "A8"], "fingerprints": 2} |
| per_file_collision_workbook_a_mutated_one_format_CUST-00123_unique_sources | PASS | {"display": "CUST-00123", "members": ["A3", "A5", "A6"], "fingerprints": 3} |
| all_source_fingerprints_unique_workbook_a_mutated_one_format | PASS | {"rows": 16, "unique": 16} |
| no_format_read_cell_xf_absent_workbook_a | PASS | {"cell_xf_index_rows": [0]} |
| raw_type_value_stable_across_modes_workbook_a | PASS | [] |
| no_format_read_cell_xf_absent_workbook_b | PASS | {"cell_xf_index_rows": [0]} |
| raw_type_value_stable_across_modes_workbook_b | PASS | [] |
| no_format_read_cell_xf_absent_workbook_a_mutated_one_format | PASS | {"cell_xf_index_rows": [0]} |
| raw_type_value_stable_across_modes_workbook_a_mutated_one_format | PASS | [] |
| mode_no_format_gaps_preserved_for_all_numeric_id_cells | PASS | {"gap_count": 11, "coords": ["workbook_a!A3", "workbook_a!A4", "workbook_a!A5", "workbook_a!A8", "workbook_b!A3", "workbook_b!A5", "workbook_b!A7", "workbook_a_mutated_one_format!A3", "workbook_a_mutated_one_format!A4", "workbook_a_mutated_ |
| mutation_byte_diff_exactly_one_ixfe_byte | PASS | {"direct_diffs": [2399], "audit_diffs": [2399]} |
| mutation_patch_offset_matches_A3_ixfe_field | PASS | {"patched_offsets": [2399], "a3_ixfe_low_file_offset": 2399, "mutated_A3_parsed": {"row": 2, "col": 0, "xf_index": 4, "value": 123.0, "value_repr": "123.0", "excel_coord": "A3"}} |
| mutation_untouched_value_type_A1 | PASS | {"a": ["TEXT", "'客户编号'"], "m": ["TEXT", "'客户编号'"]} |
| mutation_untouched_value_type_A2 | PASS | {"a": ["TEXT", "'00123'"], "m": ["TEXT", "'00123'"]} |
| mutation_untouched_value_type_A3 | PASS | {"a": ["NUMBER", "123.0"], "m": ["NUMBER", "123.0"]} |
| mutation_untouched_value_type_A4 | PASS | {"a": ["NUMBER", "456.0"], "m": ["NUMBER", "456.0"]} |
| mutation_untouched_value_type_A5 | PASS | {"a": ["NUMBER", "123.0"], "m": ["NUMBER", "123.0"]} |
| mutation_untouched_value_type_A6 | PASS | {"a": ["TEXT", "'CUST-00123'"], "m": ["TEXT", "'CUST-00123'"]} |
| mutation_untouched_value_type_A7 | PASS | {"a": ["TEXT", "'00042'"], "m": ["TEXT", "'00042'"]} |
| mutation_untouched_value_type_A8 | PASS | {"a": ["NUMBER", "42.0"], "m": ["NUMBER", "42.0"]} |
| mutation_only_A3_xf_changed | PASS | ["A3"] |
| mutation_A3_chain_and_display_changed | PASS | {"before": "00123", "after": "CUST-00123"} |
| mutation_format_and_xf_tables_identical | PASS | {"format_map_equal": true, "xf_list_equal": true} |
| mutation_A3_now_shares_display_with_A5_A6_but_distinct_coord | PASS | {"A3_coord": "A3", "A5_coord": "A5", "A6_coord": "A6"} |
| libreoffice_csv_display_workbook_a | PASS | {"mismatches": [], "compared_count": 8} |
| libreoffice_csv_display_workbook_b | PASS | {"mismatches": [], "compared_count": 8} |
| libreoffice_csv_display_workbook_a_mutated_one_format | PASS | {"mismatches": [], "compared_count": 8} |
| secondary_xlrd_reader_miniconda3_python | PASS | {"/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58649/workspace/customer-id-evidence/fixtures/customer_ids_a.xls": {"xlrd_version": "1.2.0", "xlrd_file": "/Users/apple/miniconda3/lib/python3.11/site-packages/xlrd/__ini |
| secondary_xlrd_reader_usr_python3 | SKIP/WARN | Traceback (most recent call last):
  File "/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58649/workspace/customer-id-evidence/src/secondary_reader.py", line 7, in <module>
    import xlrd
ModuleNotFoundError: No module |