# Minimized repro

- original case: `paragraphs--lf--utf16-bom` / schedule `fixed-2`
- minimizer: deterministic greedy single-byte deletion, predicate = tree mismatch
- predicate calls: 613
- minimized length: 4 bytes
- payload repr: `b'\xff\xfe\x00\x00'`
- boundaries: [2, 4]
- reference encoding: windows-1252; streamed encoding: utf-16le

Non-streaming reference tree (`reference.tree.txt`):
```
<{http://www.w3.org/1999/xhtml}html> [] text=None
  <{http://www.w3.org/1999/xhtml}head> [] text=None
  <{http://www.w3.org/1999/xhtml}body> [] text='ÿþ'
```

Segmented tree (`streamed.tree.txt`):
```
<{http://www.w3.org/1999/xhtml}html> [] text=None
  <{http://www.w3.org/1999/xhtml}head> [] text=None
  <{http://www.w3.org/1999/xhtml}body> [] text=None
```