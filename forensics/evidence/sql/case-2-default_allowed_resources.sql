WITH
base AS (
  
            SELECT database_name AS parent, table_name AS child
            FROM catalog_tables
            UNION ALL
            SELECT database_name AS parent, view_name AS child
            FROM catalog_views
        
),
all_rules AS (
  SELECT parent, child COLLATE NOCASE AS child, allow, reason, 'duty-new-policy' AS source_plugin FROM (
                SELECT :_ds_a10_0_rule_parent AS parent, :_ds_a10_0_rule_child AS child, 1 AS allow, :_ds_a10_0_rule_reason AS reason
            ) UNION ALL SELECT parent, child COLLATE NOCASE AS child, allow, reason, 'datasette.default_permissions' AS source_plugin FROM (
                
            SELECT database_name AS parent, value AS child, 0 AS allow,
                'SQLite statistics tables are denied by default' AS reason
            FROM catalog_databases
            CROSS JOIN json_each(:_ds_a10_1_sqlite_statistics_names)
        
            ) UNION ALL SELECT parent, child COLLATE NOCASE AS child, allow, reason, 'datasette.default_permissions' AS source_plugin FROM (
                SELECT NULL AS parent, NULL AS child, 1 AS allow, :_ds_a10_2_reason_12 AS reason
            ) UNION ALL SELECT parent, child COLLATE NOCASE AS child, allow, reason, 'datasette.default_permissions.sqlite_statistics' AS source_plugin FROM (
                SELECT :_ds_a10_3_cfg_0_parent AS parent, :_ds_a10_3_cfg_0_child AS child, :_ds_a10_3_cfg_0_allow AS allow, :_ds_a10_3_cfg_0_reason AS reason
            )
),
child_agg AS (
  SELECT parent, child,
         MAX(CASE WHEN allow = 0 THEN 1 ELSE 0 END) AS any_deny,
         MAX(CASE WHEN allow = 1 THEN 1 ELSE 0 END) AS any_allow,
         json_group_array(CASE WHEN allow = 0 THEN source_plugin || ': ' || reason END) AS deny_reasons,
         json_group_array(CASE WHEN allow = 1 THEN source_plugin || ': ' || reason END) AS allow_reasons
  FROM all_rules WHERE parent IS NOT NULL AND child IS NOT NULL
  GROUP BY parent, child
),
parent_agg AS (
  SELECT parent,
         MAX(CASE WHEN allow = 0 THEN 1 ELSE 0 END) AS any_deny,
         MAX(CASE WHEN allow = 1 THEN 1 ELSE 0 END) AS any_allow,
         json_group_array(CASE WHEN allow = 0 THEN source_plugin || ': ' || reason END) AS deny_reasons,
         json_group_array(CASE WHEN allow = 1 THEN source_plugin || ': ' || reason END) AS allow_reasons
  FROM all_rules WHERE parent IS NOT NULL AND child IS NULL
  GROUP BY parent
),
global_agg AS (
  SELECT 
         MAX(CASE WHEN allow = 0 THEN 1 ELSE 0 END) AS any_deny,
         MAX(CASE WHEN allow = 1 THEN 1 ELSE 0 END) AS any_allow,
         json_group_array(CASE WHEN allow = 0 THEN source_plugin || ': ' || reason END) AS deny_reasons,
         json_group_array(CASE WHEN allow = 1 THEN source_plugin || ': ' || reason END) AS allow_reasons
  FROM all_rules WHERE parent IS NULL AND child IS NULL
),
decisions AS (
  SELECT
    b.parent, b.child,
    -- Cascading permission logic: child -> parent -> global, DENY beats ALLOW at each level
    -- Priority order:
    --   1. Child-level deny  2. Child-level allow
    --   3. Parent-level deny 4. Parent-level allow
    --   5. Global-level deny 6. Global-level allow
    --   7. Default deny (no rules match)
    CASE
      WHEN ca.any_deny = 1 THEN 0
      WHEN ca.any_allow = 1 THEN 1
      WHEN pa.any_deny = 1 THEN 0
      WHEN pa.any_allow = 1 THEN 1
      WHEN ga.any_deny = 1 THEN 0
      WHEN ga.any_allow = 1 THEN 1
      ELSE 0
    END AS is_allowed,
    CASE
      WHEN ca.any_deny = 1 THEN ca.deny_reasons
      WHEN ca.any_allow = 1 THEN ca.allow_reasons
      WHEN pa.any_deny = 1 THEN pa.deny_reasons
      WHEN pa.any_allow = 1 THEN pa.allow_reasons
      WHEN ga.any_deny = 1 THEN ga.deny_reasons
      WHEN ga.any_allow = 1 THEN ga.allow_reasons
      ELSE '[]'
    END AS reason
  FROM base b
  LEFT JOIN child_agg ca ON ca.parent = b.parent AND ca.child = b.child
  LEFT JOIN parent_agg pa ON pa.parent = b.parent
  CROSS JOIN global_agg ga
)
SELECT parent, child, reason
FROM decisions
WHERE is_allowed = 1
  AND parent = :filter_parent
ORDER BY parent, child
