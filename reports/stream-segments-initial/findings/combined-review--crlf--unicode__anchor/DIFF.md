case: combined-review--crlf--unicode
schedule: anchor (在 < > CR LF 及非 ASCII 单位之后设边界)
encoding reference=utf-8 streamed=utf-8
tree_equal=False review_equal=True

first tree divergence:
{
  "line_index": 1,
  "reference": "  <{http://www.w3.org/1999/xhtml}head> [] text='\\n'",
  "streamed": "  <{http://www.w3.org/1999/xhtml}head> [] text='\\n\\n'"
}

review value differences:
[]

error: <none>