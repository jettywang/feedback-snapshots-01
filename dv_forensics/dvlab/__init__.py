"""独立的 XlsxWriter 数据验证解包与逐格引用诊断工具包。

只依赖 Python 标准库；所有结论都从 .xlsx (ZIP+XML) 解包结果推导，
不调用任何办公软件。
"""

__all__ = ["refs", "unpack", "evaluate", "literal", "model", "report"]
