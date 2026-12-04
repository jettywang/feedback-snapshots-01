# 值班发布门禁看板

```
值班发布门禁看板（同一声明按两个项目实际门禁各跑一遍；打开一项例外批准后再跑）
声明: ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0
============================================================================================
阶段            | 项目门禁                 | 词表版本                      | 词表判断                         | 授权判断                                 | 门禁     | 值班动作       | 机器标签                      
----------------+--------------------------+-------------------------------+----------------------------------+------------------------------------------+----------+----------------+-------------------------------
第一轮(批准前)  | internal-acme            | company-registry@1.0.0        | 缺词条 ACME-LOCAL-EULA-1.0       | 未进入授权评估                           | 阻断     | 补词表         | MISSING_VOCABULARY            
第一轮(批准前)  | partner-co               | partner-vocab-2026-11@2026.11 | 缺词条 ACME-LOCAL-EULA-1.0       | 未进入授权评估                           | 阻断     | 补词表         | MISSING_VOCABULARY            
第二轮(批准后)  | internal-acme            | company-registry@1.1.0        | 已识别（company-registry@1.1.0） | 获准（approval:APR-2026-1205-WITH 授权） | 放行     | 放行           | AUTHORIZED                    
第二轮(批准后)  | partner-co               | partner-vocab-2026-11@2026.11 | 缺词条 ACME-LOCAL-EULA-1.0       | 未进入授权评估                           | 阻断     | 补词表         | MISSING_VOCABULARY            
词表切换复核    | internal-acme            | 1.1.0                         | 当前版本复核                     | 解析通过，但 WITH 组合未获准             | —        | 按复核结论处置 | PRIOR_RESOLVED_TO_COMBO_DENIED
词表切换复核    | partner-co               | 2026.11                       | 当前版本复核                     | 仍缺词条：词表不能识别该标识             | —        | 按复核结论处置 | PRIOR_HELD_MISSING_VOCAB      
旧批准复核      | internal-acme            | 1.1.0                         | 同键同角色                       | 旧批准范围授权                           | 可继续   | 继续(限裸声明) | OLD_APPROVAL_CONTINUES        
旧批准×WITH范围 | internal-acme            | v2 当前词表                   | 组合可解析                       | 范围不匹配                               | 不可覆盖 | 凭新例外批准   | SCOPE_MISMATCH                
动作分类对照    | partner-co               | partner-vocab-2026-11@2026.11 | 缺词条 ACME-LOCAL-EULA-1.0       | 未进入授权评估                           | 阻断     | 补词表         | MISSING_VOCABULARY            
动作分类对照    | internal-acme            | company-registry@1.1.0        | 已识别（company-registry@1.1.0） | 组合未获准                               | 阻断     | 重新确认       | COMBO_NOT_APPROVED            
动作分类对照    | internal-acme(hard-deny) | company-registry@1.1.0        | 已识别（company-registry@1.1.0） | 组合未获准                               | 阻断     | 停止发布       | COMBO_NOT_APPROVED            
--------------------------------------------------------------------------------------------
三类处置的判据：缺词条 → 补词表（词表证据）；解析通过但 WITH 组合未获准 → 重新确认例外（授权证据）；策略硬禁止 → 停止发布。旧裸许可批准在当前词表同键同角色且政策仍覆盖时可继续，但不延伸到 WITH 组合。
```
