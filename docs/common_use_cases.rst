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


Read the namespace of an element
--------------------------------

The tag of an element depends on the ``namespace_html_elements`` option, but
its actual namespace does not. Use :func:`tinyhtml5.get_namespace` to tell
elements with the same local name apart:

.. code-block:: python

   from tinyhtml5 import get_namespace, parse
   document = parse(
       "<html><head><title>Document</title></head><body>"
       "<svg><title>Graphic</title><foreignObject><p>Paragraph</p>"
       "</foreignObject></svg></body></html>",
       namespace_html_elements=False)
   titles = [
       element for element in document.iter()
       if element.tag.rsplit("}", 1)[-1] == "title"]
   assert [get_namespace(title) for title in titles] == [
       "http://www.w3.org/1999/xhtml", "http://www.w3.org/2000/svg"]
   assert get_namespace(document.find(".//p")) == "http://www.w3.org/1999/xhtml"
