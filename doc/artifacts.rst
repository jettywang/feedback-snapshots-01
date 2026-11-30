:mod:`macholib.artifacts` --- Shared artifact scope boundary
============================================================

.. module:: macholib.artifacts
   :synopsis: Scope checks and auditable identities for artifact inputs

The command line tools and the library traversal helpers accept the same
two kinds of artifact input:

* an approved directory tree, walked recursively with :func:`os.walk`;
* an explicitly approved single file.

Both kinds pass through :class:`ArtifactScope` before a file is opened.
That gives every accepted artifact an auditable identity and records the
approval that admitted it.

.. class:: ArtifactIdentity

   A ``namedtuple`` with ``path``, ``resolved_path``, ``device``,
   ``inode``, ``size``, ``is_alias``, ``link_device`` and ``link_inode``.

   ``device`` and ``inode`` identify the file that is read.  For an
   alias those fields describe the target, while ``link_device`` and
   ``link_inode`` describe the approved path itself.  Use
   :meth:`same_file` to compare two identities.

.. class:: Approval

   A ``namedtuple`` with ``kind`` (``tree`` or ``file``), ``path`` and
   the ``identity`` of the approved input.

.. class:: Artifact

   A ``namedtuple`` with ``path``, ``identity`` and ``approval``.
   ``kind`` is ``"artifact"`` and ``source`` is the approval kind.

.. class:: ScanError

   A ``namedtuple`` with ``path``, ``identity``, ``approval`` and
   ``error``.  ``kind`` is ``"error"``.  A scan error belongs to the
   input that produced it; the remaining approved inputs are still
   scanned.

.. class:: ArtifactScope

   .. method:: approve_tree(path)

      Approve *path* as a directory tree.  Raises
      :class:`ArtifactScopeError` when *path* is missing or is not a
      directory.

   .. method:: approve_file(path)

      Approve *path* as a single file.  Raises
      :class:`ArtifactScopeError` when *path* is missing or is a
      directory.

   .. method:: approve_input(path)

      Approve *path* as a tree when it is a directory, otherwise as an
      explicitly approved single file.  This is the positional command
      line policy.

   .. method:: approval_for(path)

      Return the approval that covers *path*, or ``None``.  Tree
      approvals cover candidates by their requested (lexical) location.

   .. method:: scan()

      Yield :class:`Artifact` and :class:`ScanError` values.  Each
      candidate is scope-checked before it is read.

   .. method:: read_path(path)

      Check and read one candidate.  Returns ``None`` for a non-Mach-O
      file, otherwise an :class:`Artifact` or :class:`ScanError`.

.. function:: scan_artifacts(trees=(), approved_files=())

   Approve the inputs and return the scan iterator.

.. function:: iter_platform_artifacts(trees=(), approved_files=())

   Library entry point.  Yields the same :class:`Artifact` and
   :class:`ScanError` values as :meth:`ArtifactScope.scan`.

.. function:: macholib.util.iter_platform_artifacts(dst)

   Convenience wrapper that walks one approved tree and yields
   identity-bearing records.  ``macholib.util.iter_platform_files``
   keeps yielding path strings for existing callers.

.. function:: artifact_record(artifact)

   Return a serialisable record with the requested path, resolved path,
   device/inode identity and the approval (kind, path, device and inode)
   that admitted the artifact.

Alias policy
------------

Authority is attached to the approved path, not to the target.  An alias
inside an approved tree is scanned and identified by the alias path, and
its identity records both the link and the target.  Approving a single
file approves that path only; it does not widen into an approval for the
target's directory.

Read errors
-----------

Read errors are reported as :class:`ScanError` values.  The command line
tools write the error to standard error and continue with the other
approved inputs, returning a non-zero status.  The library exposes the
same errors so callers can audit a partial scan.

Command line
------------

``find`` and ``dump`` accept directories and explicit files.  Use
``--approved-file PATH`` to approve one specific file::

    python -mmacholib find --approved-file ./build/tool
