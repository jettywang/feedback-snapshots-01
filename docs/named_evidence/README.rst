==============================
命名区域证据迁移（Named Evidence）
==============================

背景
====

历史调查表把证据存放在旧工作簿（``.xls``）的*命名区域*（BIFF ``NAME`` 记录）里。
其中一部分名称在定义时使用了**相对引用**。相对引用在文件中只保存带符号的偏移量和
相对/绝对标志，并不保存“相对哪个单元格”。这个基准单元格就是定义名称时的查看位置
（活动单元格 / 光标位置）。

因此，同一个相对命名区域，在不同的查看位置下会指向不同的真实单元格。普通的绝对范围
读取方式（``Name.area2d`` / ``Name.cell``）只能处理绝对引用，遇到相对引用会失败或产生
误导。本模块在不改动该读取路径的前提下，增加一层**可审计**的证据重建逻辑。

定位条件（锚点）
================

相对引用只在能够确定锚点时才解析，锚点按以下优先级取用：

1. **迁移台账中的已知查看位置**（``check_positions.json``）。这是最可信的来源，
   每条都带人工核查台账编号与说明。
2. **``WINDOW2`` 记录保存的活动单元格**。这是文件最后一次保存时每张表的光标位置，
   仅在没有台账条目、且确认保存位置可信时作为回退（``use_window2``，默认开启）。

两者都缺失，或显式关闭 ``WINDOW2`` 回退时，相对名称不会被猜测到某个单元格，而是
如实记录不确定性并进入**人工复核队列**。

BIFF 标志位（修正点）
====================

BIFF8 的区域引用（``tArea3d`` / ``tRef3d``）中，行与列的相对标志位于不同的位：

* 行字（16 位）：bit 15 为行相对标志，数值为带符号 16 位偏移；
* 列字（16 位）：bit 14 为列相对标志，bit 15 保留，低 8 位为带符号列偏移。

``xlrd.formula.adjust_cell_addr_biff8`` 从列字读取行相对标志，对 ``tArea3d`` 会误判
部分相对引用。``xlrd.named_evidence`` 因此直接从原始公式字节按规范重算标志，工作表
定位仍复用 xlrd 的 SUPBOOK/EXTERNBOOK 信息（``get_externsheet_local_range``）。

模块与脚本
==========

``xlrd/named_evidence.py``
  解析 ``WINDOW2`` 查看位置、按 BIFF 规范解码引用 token、结合锚点换算真实单元格，
  并输出带来源与不确定性的结构化结果。

``scripts/build_named_evidence_samples.py``
  环境中没有可写 ``.xls`` 的库，因此通过对 ``tests/samples/namesdemo.xls`` 做
  *等长原地改写*（仅修改相对公式的偏移，记录与流长度不变，OLE 容器无需重建）生成样例：

  * ``survey_anchor_alpha.xls``：相对名称，台账锚点 ``Sheet1!K11`` -> 真实单元格
    ``Sheet1!A11``；
  * ``survey_anchor_bravo.xls``：部分相对名称，台账锚点 ``Sheet3!A27`` -> 真实区域
    ``Sheet3!A9:H11``；
  * ``survey_no_anchor.xls``：相对名称但无任何可用锚点，必须转人工复核。

  绝对引用无需改造，``namesdemo.xls`` 中的 ``Sales`` 等名称即作为绝对引用样例。

``scripts/migrate_named_evidence.py``
  读取台账与样例，逐工作簿生成 ``docs/named_evidence/migration_report.json`` 与
  ``migration_report.md``，并打印人工复核条数。Markdown 报告逐项给出名称、类型、
  结论、所用锚点条件、真实位置、回点到的实际单元格值以及来源/不确定性说明。

运行
====

::

    python scripts/build_named_evidence_samples.py
    python scripts/migrate_named_evidence.py
    python -m pytest -q tests/test_named_evidence.py

报告中的每条结论都保留来源（``manifest`` / ``window2``）与原始定义（``raw_formula``），
无法确认的条目不臆造位置，统一标记 ``needs_review`` 并附原因，供人工复核。
