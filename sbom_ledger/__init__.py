"""版本绑定的 license-expression 词表升级与审批回放工具。

模块把两份小型许可证/例外词表当作可版本化的解析符号集合，围绕
``license_expression.Licensing`` 提供：

- 词表加载与“真正参与解析的符号/例外集合”指纹绑定；
- v1 -> v2 映射差异分类（变更 / 移除 / 新增）；
- 维护人审批台账（JSONL，决策 ID 由判断内容派生，可幂等重做）；
- 历史清单逐条回放与升级后重解析，输出需核验差异；
- 确定性报告与 replay 校验。
"""

__version__ = "0.1.0"

VOCAB_SCHEMA = "sbom-license-vocab/1"
INVENTORY_SCHEMA = "sbom-historical-inventory/1"
REPORT_SCHEMA = "sbom-resolution-report/1"
