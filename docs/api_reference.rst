API Reference
=============

.. module:: tinyhtml5

.. autofunction:: parse

Context-bound parsing
---------------------

A fragment only has a meaning relative to the container element it is parsed
in. The same table fragment keeps its structure in a ``tbody`` container but
is reduced to plain text in a generic ``div`` container. The helpers below
bind the parsing context chosen for each call to its result, so applications
can reject a preview whose container does not match the expected one.

.. autoclass:: ContextualHTMLParser
   :members:

.. autofunction:: parse_fragment

.. autofunction:: parse_document

.. autofunction:: approve_fragment

.. autoclass:: ParseResult
   :members:

.. autoclass:: ParseContext
   :members:

.. autoexception:: ContainerMismatchError
