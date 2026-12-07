"""隐私归档保留策略迁移核对套件。

模块划分：
- timecore: 独立的 Excel 纪元序列编解码、时区解析与保留决定计算（不依赖 XlsxWriter）。
- schema: 工作簿表头与列约定。
- build_workbooks: 用仓库内 XlsxWriter 生成旧表与两种纪元短表。
- readback: 仅用标准库 zipfile/XML 从保存的 .xlsx 读回真实单元格序列与纪元标志。
- verify: 三方对账、独立复算、检查清单与报告/CSV/JSON 输出。
- pipeline: 一键 构建 -> 读回 -> 核对 -> 出报告。
"""

__version__ = "1.0.0"
