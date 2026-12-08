# Minimized repro

- original case: `paragraphs--crlf--unicode` / schedule `anchor`
- minimizer: deterministic greedy single-code-point deletion, predicate = tree mismatch
- predicate calls: 320
- minimized length: 3 code-points
- payload repr: `'>\r\n'`
- boundaries: [1, 2, 3]
- reference encoding: utf-8; streamed encoding: utf-8

Non-streaming reference tree (`reference.tree.txt`):
```
<{http://www.w3.org/1999/xhtml}html> [] text=None
  <{http://www.w3.org/1999/xhtml}head> [] text=None
  <{http://www.w3.org/1999/xhtml}body> [] text='>\n'
```

Segmented tree (`streamed.tree.txt`):
```
<{http://www.w3.org/1999/xhtml}html> [] text=None
  <{http://www.w3.org/1999/xhtml}head> [] text=None
  <{http://www.w3.org/1999/xhtml}body> [] text='>\n\n'
```