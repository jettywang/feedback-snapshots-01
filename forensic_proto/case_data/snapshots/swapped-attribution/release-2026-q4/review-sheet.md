# 依赖审查单 FB-20261205-WORK-58477（分支 release/2026-q4）

- 分支位置：`release/2026-q4`
- 文档角色：发布分支上的审查单当前原文；重新排版后使用别名、括号与不同空格
- 取证约定：`license-expr` 代码块内每行是一项登记的许可证表达式原文

```license-expr
(  Apache-2.0-License   WITH   FDE-1.0  )
```

## 登记项与旧批准对应关系

- 组件 `widget-core`（发布分支）：同一个例外 `Forensic-Demo-Exception`
  在本分支跟随第二项许可 `Apache-2.0`；当前原文写作别名 `Apache-2.0-License`
  与例外别名 `FDE-1.0`，并带外层括号和多余空格，旧批准号 `APR-003`。

> 逻辑配对经 license-expression 词法与渲染归一后应为
> `Apache-2.0 WITH Forensic-Demo-Exception`，与旧批准记录一致；
> 但原文范围必须按本文件当前字符位置重新计算。
