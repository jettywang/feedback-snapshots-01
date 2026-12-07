Common Use Cases
================


Parse HTML document from string
-------------------------------

.. code-block:: python

   from tinyhtml5 import parse
   document = parse('<html><body><p>This is a doc</p></body></html>')


Parse HTML document from file
-----------------------------

To open a file, it is possible to provide a path:

.. code-block:: python

   from pathlib import Path
   from tinyhtml5 import parse
   document = parse("/path/to/file.html")

It is possible to use a :class:`pathlib.Path`:

.. code-block:: python

   from pathlib import Path
   from tinyhtml5 import parse
   document = parse(Path("/path/to/file.html"))

Providing a file descriptor with open is also allowed:

.. code-block:: python

   from tinyhtml5 import parse
   with open("/path/to/file.html", "rb") as fd:
       document = parse(fd)


Locate the source of a text or tail fragment
--------------------------------------------

The parser returns a plain :class:`xml.etree.ElementTree.Element` whose values
and serialization are unchanged. When a table fixup moves text, the same
characters can end up concatenated into the ``text`` or ``tail`` of another
element. :func:`tinyhtml5.get_text_sources` maps every stored fragment back to
the input range that produced it::

   from tinyhtml5 import parse, get_text_sources

   source = '<div><p></p>lead<table>s&#97;me<td>same</td></table></div>'
   tree = parse(source)
   sources = get_text_sources(tree)

   lead = tree.find(".//{*}p")
   for piece in sources.for_slot(lead, tail=True):
       print(piece.data, source[piece.span[0]:piece.span[1]])

Offsets are counted in the normalized character stream (decoded text, with
``\r\n`` and ``\r`` turned into ``\n``), so the returned ``TextSource.raw``
matches ``sources.text[piece.span[0]:piece.span[1]]``. ``piece.position`` gives
the 1-based line and 0-based column of that range, and ``piece.offset`` gives
the offset of the fragment inside the stored ``text`` or ``tail``. Ranges
survive parser moves because they follow the element that stores the text.
