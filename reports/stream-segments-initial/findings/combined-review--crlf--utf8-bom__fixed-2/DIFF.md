case: combined-review--crlf--utf8-bom
schedule: fixed-2 (每 2 个码位/字节一个边界)
encoding reference=utf-8 streamed=utf-8
tree_equal=False review_equal=True

first tree divergence:
{
  "line_index": 1,
  "reference": "  <{http://www.w3.org/1999/xhtml}head> [] text='\\n'",
  "streamed": "  <{http://www.w3.org/1999/xhtml}head> [] text=None"
}

review value differences:
[]

error: <none>