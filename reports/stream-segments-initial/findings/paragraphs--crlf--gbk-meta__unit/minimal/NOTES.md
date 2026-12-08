# Minimized repro

- original case: `paragraphs--crlf--gbk-meta` / schedule `unit`
- minimizer: deterministic greedy single-byte deletion, predicate = tree mismatch
- predicate calls: 418
- minimized length: 22 bytes
- payload repr: `b'<meta charset="gbk">\r\n'`
- boundaries: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22]
- reference encoding: gbk; streamed encoding: gbk

Non-streaming reference tree (`reference.tree.txt`):
```
<{http://www.w3.org/1999/xhtml}html> [] text=None
  <{http://www.w3.org/1999/xhtml}head> [] text=None
    <{http://www.w3.org/1999/xhtml}meta> [charset='gbk'] text=None
    tail='\n'
  <{http://www.w3.org/1999/xhtml}body> [] text=None
```

Segmented tree (`streamed.tree.txt`):
```
<{http://www.w3.org/1999/xhtml}html> [] text=None
  <{http://www.w3.org/1999/xhtml}head> [] text=None
    <{http://www.w3.org/1999/xhtml}meta> [charset='gbk'] text=None
    tail='\n\n'
  <{http://www.w3.org/1999/xhtml}body> [] text=None
```