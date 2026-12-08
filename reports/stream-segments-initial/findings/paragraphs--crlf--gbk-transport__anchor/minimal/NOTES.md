# Minimized repro

- original case: `paragraphs--crlf--gbk-transport` / schedule `anchor`
- minimizer: deterministic greedy single-byte deletion, predicate = tree mismatch
- predicate calls: 377
- minimized length: 3 bytes
- payload repr: `b'>\r\n'`
- boundaries: [1, 2, 3]
- reference encoding: gbk; streamed encoding: gbk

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