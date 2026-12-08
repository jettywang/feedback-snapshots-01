case: combined-review--crlf--unicode
schedule: unit (cuts=1..n，最大化碎片)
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