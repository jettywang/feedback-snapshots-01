# Minimized repro

- original case: `paragraphs--lf--utf8-bom` / schedule `anchor`
- minimizer: deterministic greedy single-byte deletion, predicate = tree mismatch
- predicate calls: 471
- minimized length: 3 bytes
- payload repr: `b'\xef\xbb\xbf'`
- boundaries: [1, 2, 3]
- reference encoding: utf-8; streamed encoding: windows-1252

Non-streaming reference tree (`reference.tree.txt`):
```
<{http://www.w3.org/1999/xhtml}html> [] text=None
  <{http://www.w3.org/1999/xhtml}head> [] text=None
  <{http://www.w3.org/1999/xhtml}body> [] text=None
```

Segmented tree (`streamed.tree.txt`):
```
<{http://www.w3.org/1999/xhtml}html> [] text=None
  <{http://www.w3.org/1999/xhtml}head> [] text=None
  <{http://www.w3.org/1999/xhtml}body> [] text='ï»¿'
```