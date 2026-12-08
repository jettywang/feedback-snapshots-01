case: paragraphs--crlf--utf16-bom
schedule: unit (cuts=1..n，最大化碎片)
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
    "path": "$.headings.h1",
    "reference": "['段落审阅']",
    "streamed": "<missing>"
  },
  {
    "path": "$.paragraphs.length",
    "reference": "3",
    "streamed": "0"
  },
  {
    "path": "$.title",
    "reference": "'段落样例'",
    "streamed": "None"
  }
]

error: <none>