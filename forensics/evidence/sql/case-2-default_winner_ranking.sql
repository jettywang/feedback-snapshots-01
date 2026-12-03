
        WITH a0_rules AS (
        SELECT parent, child COLLATE NOCASE AS child, allow, reason, 'duty-new-policy' AS source_plugin FROM (
                SELECT :_ds_a10_0_rule_parent AS parent, :_ds_a10_0_rule_child AS child, 1 AS allow, :_ds_a10_0_rule_reason AS reason
            ) UNION ALL SELECT parent, child COLLATE NOCASE AS child, allow, reason, 'datasette.default_permissions' AS source_plugin FROM (
                
            SELECT database_name AS parent, value AS child, 0 AS allow,
                'SQLite statistics tables are denied by default' AS reason
            FROM catalog_databases
            CROSS JOIN json_each(:_ds_a10_1_sqlite_statistics_names)
        
            ) UNION ALL SELECT parent, child COLLATE NOCASE AS child, allow, reason, 'datasette.default_permissions' AS source_plugin FROM (
                SELECT NULL AS parent, NULL AS child, 1 AS allow, :_ds_a10_2_reason_11 AS reason
            ) UNION ALL SELECT parent, child COLLATE NOCASE AS child, allow, reason, 'datasette.default_permissions.sqlite_statistics' AS source_plugin FROM (
                SELECT :_ds_a10_3_cfg_0_parent AS parent, :_ds_a10_3_cfg_0_child AS child, :_ds_a10_3_cfg_0_allow AS allow, :_ds_a10_3_cfg_0_reason AS reason
            )
        )
        SELECT parent, child, allow, reason, source_plugin,
               CASE
                 WHEN child IS NOT NULL THEN 2
                 WHEN parent IS NOT NULL THEN 1
                 ELSE 0
               END AS depth
        FROM a0_rules
        WHERE (parent IS NULL OR parent = :_check_parent)
          AND (child IS NULL OR child = :_check_child)
        ORDER BY
          depth DESC,
          CASE WHEN allow = 0 THEN 0 ELSE 1 END,
          source_plugin
    
