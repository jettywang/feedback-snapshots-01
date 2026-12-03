# 维护窗口时间规则审阅报告

- 固定日期: 2026-12-04
- 工具: check-jsonschema(本地 .venv,正式入口 = 默认启用格式检查;预览入口 = `--disable-formats date-time`)

## 审阅确认:字段与规则

- 校验字段: `$.legacyWindow.start/end`(老作业本地钟面)与 `$.releaseWindow.start/end`(跨时区发布时点)。
- 两处窗口引用同一份规则 `#/$defs/windowTime`(`type: string, format: date-time`),见 `schema.json`。
- 实际执行的时间规则: check-jsonschema 把 `date-time` 绑定到 RFC3339 校验器
  (`src/check_jsonschema/formats/__init__.py:78` → `src/check_jsonschema/formats/implementations/rfc3339.py`),
  强制 `Z` 或 `±hh:mm` 显式偏移;只有日期+钟面、无偏移的写法一律拒绝。

## 运行记录

| # | 入口 | 命令要点 | 样例 | 结果 |
|---|------|----------|------|------|
| 1 | 正式 | `--schemafile schema.json` | instance-legacy + instance-release | 通过 (exit 0) |
| 2 | 正式 | 同上 + 旧选项 `--format-regex default` | 同上 | 通过 (exit 0),旧格式选项仍支持 |
| 3 | 正式 | 同 1 | instance-historical(无偏移) | 失败 (exit 1) |
| 4 | 预览 | `--disable-formats date-time` | 全部三个样例 | 通过 (exit 0) |

运行 3 的失败证据(同时证明正式入口确实执行了时间规则、且定位到字段):

```
instance-historical.json::$.legacyWindow.start: '2026-12-04T01:00:00' is not a 'date-time'
instance-historical.json::$.legacyWindow.end:   '2026-12-04T03:00:00' is not a 'date-time'
```

## 结果分类

- **未执行时间规则**: 运行 4(预览入口)。格式检查被关闭,连无偏移的历史写法也通过,
  仅用于预览,不能作为任何批准依据。
- **采用当地时间**: 运行 1 中的 `instance-legacy.json`。`-00:00` 语法上是合法 RFC3339,
  但按 RFC3339 §4.3 其语义为"偏移未知/当地时间",只证明本地钟面写法合法,
  未锚定跨时区时点——老作业看钟面可用,不能据此确定发布时点。
- **已核实明确偏移**: 运行 1 中的 `instance-release.json`。`+08:00` 显式偏移,
  正式入口执行了 RFC3339 规则并通过,证据完整。

## 批准结论

只有「正式入口 + 已核实明确偏移」的结果可作为发布批准,即运行 1 中
`instance-release.json` 的 `$.releaseWindow.start/end`。预览结果(运行 4)与
当地时间结果(`-00:00`)均不具备批准资格;历史无偏移写法在正式入口已被拒绝(运行 3)。
