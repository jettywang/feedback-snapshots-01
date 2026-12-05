__跨输出链接可见性 · 样例报告__

同一份 DOCX 同时服务内网知识库（内部导出，保留全部目的地）与合作方（外发导出，仅保留文件内目录导航）。

__目录（文件内导航，外发后仍可点击）__

[一、关系链接：显式关系（w:hyperlink \+ r:id）	1](\#\_Toc\_Chapter1)

[二、字段链接：HYPERLINK 域指令	2](\#\_Toc\_Chapter2)

[三、可点图片：替代文字与图片点击关系	2](\#\_Toc\_Chapter3)

[附录、公开许可与外发策略说明	3](\#\_Toc\_Appendix)

# <a id="_Toc_Chapter1"></a>一、关系链接：显式关系（w:hyperlink \+ r:id）

本章演示 DOCX 中通过文档关系（relationships）表达的链接：w:hyperlink 使用 r:id 指向 word/\_rels/document\.xml\.rels 中的关系目标。

下面的导航由显式关系链接提供：

[链接可见性知识库导航](https://portal\.intranet\.example/knowledge/link\-visibility)

文档内跳转示例：[跳到第三章的公开图片](\#\_Toc\_Chapter3)；该锚点导航在内部与外发导出中都保持可点。

# <a id="_Toc_Chapter2"></a>二、字段链接：HYPERLINK 域指令

本章演示字段链接：HYPERLINK 指令写在 w:instrText 中，由复杂域的 begin / separate / end 包裹，不经过关系部件。

下面的导航由 HYPERLINK 字段提供，目的地与上一节的关系链接相同：

[链接可见性知识库导航](https://portal\.intranet\.example/knowledge/link\-visibility)

两种 OOXML 表达得到同一链接；外发策略按各自实际来源（关系 / 字段）判断，一致地收起站外目的地，但保留导航文字。

# <a id="_Toc_Chapter3"></a>三、可点图片：替代文字与图片点击关系

下图是带替代文字的可点图片：wp:docPr 的 descr 生成图片替代文本，a:hlinkClick 通过 r:id 指向图片点击关系；a:blip 的 r:embed 指向包内图片资产。

[![公开许可示意图：蓝色方块代表显式关系链接，绿色三角代表字段链接（图片本身按 CC0 1\.0 授权）](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAKAAAABkCAIAAACO1KzYAAABZklEQVR42u3RW20DURBEQaMwg5AxDUMLvICwI0XKt3d3Zu5j6qgRdN1e2rqbCwALsAALsAALsAADFmABFmABFmABBizA2hT46/mz3Oa5\+P79AAwYMGDAEwL/6v4NMGDAqwH/6w40BgwYcITuKGPAgAEH6Q4xBgwYcJxuvTFgwIBDdYuNAQMGHK1baQwYMGDAgI/qlhkDBgw4R7fGGDBgwGm6BcaAAQPO1M02BgwYcLJuqjFgwIDzdfOMAQMGXKKbZAwYMOAq3QxjwIABA24FnKobbgwYMOBa3VhjwIABl\+sGGgMGDHiEbpQxYMCAB\+mGGAMG3B54oO51Y8CAewMP171oDBgwYMC7Ak\+ie8UYMOCuwFPpnjYGDLgl8IS654wBA\+4HPK3uCWPAgJsBT6571Bgw4E7AS\+geMgYMuA3wQrqfGwMG3KPldD80Brx5gAELsAALsAALsAADFmABFmABFmABBqw9ewNN0aLzoZiOAQAAAABJRU5ErkJggg==)](https://public\.example\.org/approved/cc0\-figure)

*图 1　公开许可示意图：图片、图注与链接文字已分别按 CC0 1\.0 另行授权，允许随合作方外发稿保留；被收起的只是站外目的地。*

[查看获准公开的原图与许可说明（CC0）](https://public\.example\.org/approved/cc0\-figure)

许可边界：图片资产 word/media/figure\.png、图注与链接文字属于同一个公开条目，已分别授权对外发布；外发时被收起的只是指向站外目的地的链接，获准公开的文字、替代文本与图片字节仍来自原 DOCX 项。

# <a id="_Toc_Appendix"></a>附录、公开许可与外发策略说明

内部导出使用 link\_policy=all：关系链接、字段链接、图片点击与全部书签跳转均保留。

外发导出使用 link\_policy=document\_anchors：仅保留文件内 \_Toc 书签导航；站外关系、字段与图片点击目的地按实际来源收起，文字、替代文本与图片原样保留。

源文件可重复使用：本 DOCX 可被 Mammoth 重复转换，包内图片字节可与导出结果中的 data URI 逐一核对。返回 [第一章](\#\_Toc\_Chapter1)。

