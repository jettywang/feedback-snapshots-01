:mod:`macholib.graphexport` --- Offline export and merge of dependency graphs
=============================================================================

.. module:: macholib.graphexport
   :synopsis: Offline export and merge of MachOGraph dependency graphs

This module exports one or more
:class:`macholib.MachOGraph.MachOGraph` instances to a plain,
JSON-serialisable structure that can be stored offline, merged and rendered
as GraphDOT text.

A node identity is never derived from a file's basename. It is composed from
the *source artifact* together with the *location* actually resolved on disk.
A reference that cannot be resolved is exported as a dedicated ``missing``
node and is never merged into a found node that happens to share the same
name. Every edge keeps the source artifact it came from, so an edge in a
merged graph can always be traced back to its origin.

.. function:: export_graph(graph, source)

   Return a dictionary describing *graph*. *source* is the path of the
   analyzed artifact and namespaces every node and edge.

.. function:: merge_exports(exports)

   Merge several exports. Nodes are only joined when they share the source,
   kind and resolved location. Missing nodes stay separate from found nodes
   and every input edge is retained and attributed to its source.

.. function:: to_dot(export, name="G")

   Render an exported or merged graph as GraphDOT text. Node ids are the
   stable export ids, while readable labels distinguish nodes that share a
   basename. Missing references are rendered with a dashed style.

.. function:: write_export(path, export)
.. function:: read_export(path)

   Write an export to disk as pretty-printed JSON, or read it back.
