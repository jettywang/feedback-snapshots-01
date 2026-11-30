:mod:`macholib.MachoGraph` --- Graph data structure of Mach-O dependencies
===============================================================================

.. module:: macholib.MachOGraph
   :synopsis: Graph data structure of Mach-O dependencies

This module defines the class :class:`MachOGraph` which represents the
direct and indirect dependencies of one or more  Mach-O files on
other (library) files.

.. class:: MachOGraph(debug=0, graph=None, env=None, executable_path=None, finder=None)

   Builds the dependency graph.

   The optional *finder* argument overrides the dyld search used to
   resolve references.  It must accept the same keyword arguments as
   :func:`macholib.dyld.dyld_find` and return a path, or raise
   ``ValueError`` when the reference cannot be resolved.  This makes it
   possible to analyze a release offline with a fixed set of libraries.

   Dependency edges are :class:`MachOEdge` values.  The edge is a string
   equal to the historical load command name (``"load_dylib"``,
   ``"load_weak_dylib"``, ...), so existing consumers that compare edge
   data against command names keep working.  The attributes record the
   full reference:

   .. attribute:: loader

      The path of the Mach-O file that contains the load command.

   .. attribute:: slice

      A :class:`MachOSlice` value with the ``offset``, ``size``, ``arch``
      and ``subtype`` of the containing slice, along with raw ``cputype``
      and ``cpusubtype`` values.

   .. attribute:: command

      The numeric load command (for example ``LC_LOAD_DYLIB``), and
      :attr:`command_index` the position within that slice's load
      commands.

   .. attribute:: requested

      The path named by the load command, before dyld expansion.

   .. attribute:: resolved

      The path found by the finder, or ``None`` when the reference was
      not resolved.  The same requested name can resolve to different
      files in different loader contexts.

   .. attribute:: missing

      True when no file was found for the reference.

   :meth:`MachOEdge.missing_is_tolerated` is true only for a missing
   weak reference.  Approval keys from :meth:`MachOEdge.approval_key`
   include the loader, the slice, the load command and the requested
   path, so an approval for one reference never covers the same library
   name from another slice or loader context.

   The dot output produced by :meth:`itergraphreport` includes these
   attributes on each dependency edge, including weak references, which
   were previously omitted from the report.
