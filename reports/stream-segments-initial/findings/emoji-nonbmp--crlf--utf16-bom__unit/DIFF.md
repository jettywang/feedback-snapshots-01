case: emoji-nonbmp--crlf--utf16-bom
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
    "path": "$.paragraphs.length",
    "reference": "1",
    "streamed": "0"
  },
  {
    "path": "$.title",
    "reference": "'非 BMP 样例'",
    "streamed": "None"
  }
]

error: <none>