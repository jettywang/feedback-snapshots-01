# 依赖审查单 FB-20261205-WORK-58477（分支 main）

- 分支位置：`main`
- 文档角色：依赖审查单随分支保存的当前原文（文件已经过重新排版）
- 取证约定：`license-expr` 代码块内每行是一项登记的许可证表达式原文；
  块外文字只是审查备注，不参与词法定位。

```license-expr
MIT WITH Forensic-Demo-Exception
MIT
BSD-3-Clause
```

## 登记项与旧批准对应关系

- 组件 `widget-core`：表达式 `MIT WITH Forensic-Demo-Exception`，旧批准号 `APR-001`。
- 组件 `plain-util`：单独声明裸许可 `MIT`，旧批准号 `APR-002`。
- 组件 `c-parser`：表达式 `BSD-3-Clause`，旧批准号 `APR-004`。

> 取证要点：`MIT` 在第一行是 `WITH` 配对的左侧许可，在第二行是独立裸许可；
> 两者必须作为不同出现记录分别定位，不能用去重符号列表合并。
