# Minimized repro

- original case: `paragraphs--crlf--gbk-meta` / schedule `anchor`
- minimizer: deterministic greedy single-byte deletion, predicate = tree mismatch
- predicate calls: 418
- minimized length: 22 bytes
- payload repr: `b'<meta charset="gbk">\r\n'`
- boundaries: [1, 20, 21, 22]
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