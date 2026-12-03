# CI 输入格式与转换诊断包（FB-58399）

针对 check-jsonschema 0.40.0 的“格式识别 → 解析 → 数据转换 → 验证器实例”
分层诊断。完整结论与调用路径见 [`DIAGNOSIS.md`](./DIAGNOSIS.md)。

## 一分钟复现

```sh
# 从仓库根目录（需要 .venv，见 .feedback/README.md）
bash diagnostics/ci-input-convention/run_scenario.sh
cat diagnostics/ci-input-convention/evidence/summary.tsv
```

## 三个投递通道与批准约定

| 通道 | 入口脚本 | 关键约定 |
|---|---|---|
| 无扩展名工作区文件 | `audit_pipeline_check.sh extless <path>` | `--default-filetype yaml` + `--data-transform azure-pipelines` |
| 显式格式 | `audit_pipeline_check.sh explicit <path> [yaml\|json\|toml\|json5]` | `--force-filetype <fmt>` + azure 转换 |
| CI 标准输入 | `cat record.yaml \| audit_pipeline_check.sh stdin yaml` | `--default-filetype yaml` + azure 转换 |

批准参数对齐仓库 hook：`.pre-commit-hooks.yaml` 中 `check-azure-pipelines` 的
`entry`（`--builtin-schema vendor.azure-pipelines --data-transform azure-pipelines
--regex-variant nonunicode`）。

## 探针（形状-only 诊断）

```sh
.venv/bin/python diagnostics/ci-input-convention/probe/input_stage_trace.py \
  --route demo --label "..." --source file \
  --path diagnostics/ci-input-convention/records/security-gate.record \
  --default-filetype yaml --transform azure-pipelines
```

输出五段阶段记录：`format_selection` / `parse` / `transform`（含形状 diff
与指纹）/ `validator_input`（验证器实际收到的形状）/ `validation`。
诊断只保留字段键名、类型、长度与阶段状态，不复制源标量内容。

## 关键结果

- 同一枢轴字节（SHA 前缀 `ae9460916082`）在四条批准路线下，验证器收到同一
  形状指纹 `0ffc26c4f5c81248`，全部通过（exit 0）。
- 无扩展名/ stdin 且用默认 `json` 时：解析失败，转换未运行（exit 1，parse_error）。
- YAML 解析成功但漏 `--data-transform` 时：验证器收到表达式包装形状指纹
  `726c59f070ebbe47`，`$.jobs[0]` 触发 `additionalProperties`（exit 1）。

回归测试：`tests/unit/test_input_format_transform_stages.py`（13 项）。
