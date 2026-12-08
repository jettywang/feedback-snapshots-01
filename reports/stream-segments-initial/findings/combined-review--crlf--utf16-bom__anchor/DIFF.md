case: combined-review--crlf--utf16-bom
schedule: anchor (在 < > CR LF 及非 ASCII 单位之后设边界)
encoding reference=utf-16le streamed=windows-1252
tree_equal=False review_equal=False

first tree divergence:
{
  "line_index": 0,
  "reference": "<{http://www.w3.org/1999/xhtml}html> [lang='zh-CN'] text=None",
  "streamed": "<{http://www.w3.org/1999/xhtml}html> [] text=None"
}

review value differences:
[
  {
    "path": "$.figure_captions.length",
    "reference": "1",
    "streamed": "0"
  },
  {
    "path": "$.figures.length",
    "reference": "1",
    "streamed": "0"
  },
  {
    "path": "$.headings.h1",
    "reference": "['综合文档']",
    "streamed": "<missing>"
  },
  {
    "path": "$.paragraphs.length",
    "reference": "2",
    "streamed": "0"
  },
  {
    "path": "$.tables.length",
    "reference": "1",
    "streamed": "0"
  },
  {
    "path": "$.title",
    "reference": "'综合审阅样例'",
    "streamed": "None"
  }
]

error: <none>