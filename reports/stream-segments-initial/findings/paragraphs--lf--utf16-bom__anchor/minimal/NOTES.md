# Minimized repro

- original case: `paragraphs--lf--utf16-bom` / schedule `anchor`
- minimizer: deterministic greedy single-byte deletion, predicate = tree mismatch
- predicate calls: 611
- minimized length: 2 bytes
- payload repr: `b'\xff\xfe'`
- boundaries: [1, 2]
- reference encoding: utf-16le; streamed encoding: windows-1252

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
  <{http://www.w3.org/1999/xhtml}body> [] text='ÿþ'
```