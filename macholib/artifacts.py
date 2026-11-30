"""
Shared boundary for artifact inputs.

The command line tools and the library traversal helpers both accept the
same two kinds of input: an approved directory tree and an explicitly
approved single file.  This module performs the scope check for both kinds
before a file is opened, and gives every accepted artifact an auditable
identity (path, device and inode) plus the approval that admitted it.

An alias (a symbolic link) is interpreted using the policy of the path that
was approved: authority is attached to the requested path, while the
identity records the link and the target separately.  In other words, an
approved alias is not widened into an approval for its target's directory.

Read failures are represented as :class:`ScanError` values.  They only
affect the input they belong to; scanning continues with the remaining
approved inputs.
"""

from __future__ import absolute_import, print_function

import errno
import os
import stat
import struct

from collections import namedtuple

SOURCE_TREE = "tree"
SOURCE_FILE = "file"

APPROVED_FILE_OPTIONS = ("--approved-file", "--approve-file")

_TREE_ERRORS = (IOError, OSError)
_FILE_ERRORS = (IOError, OSError, ValueError, struct.error)


class ArtifactScopeError(Exception):
    """
    Raised when an input cannot be approved before it is scanned.
    """

    def __init__(self, path, error):
        self.path = path
        self.error = error
        Exception.__init__(self, error)


class ScopeViolation(Exception):
    """
    Raised when a candidate is not covered by any approved input.
    """

    def __init__(self, path, approval):
        self.path = path
        self.approval = approval
        Exception.__init__(
            self,
            "%s is outside the approved scope for %s %s"
            % (path, approval.kind, approval.path),
        )


class ArtifactIdentity(
    namedtuple(
        "ArtifactIdentity",
        "path resolved_path device inode size is_alias link_device link_inode",
    )
):
    """
    Auditable identity for an artifact.

    ``device`` and ``inode`` identify the file that is read.  For an alias
    they describe the target, while ``link_device`` and ``link_inode``
    describe the approved path itself.
    """

    __slots__ = ()

    def same_file(self, other):
        return self.device == other.device and self.inode == other.inode


class Approval(namedtuple("Approval", "kind path identity")):
    """
    The tree or single-file approval that admitted an artifact.
    """

    __slots__ = ()


class Artifact(namedtuple("Artifact", "path identity approval")):
    """
    A Mach-O artifact accepted by the scope boundary.
    """

    __slots__ = ()

    @property
    def kind(self):
        return "artifact"

    @property
    def source(self):
        return self.approval.kind


class ScanError(namedtuple("ScanError", "path identity approval error")):
    """
    A per-input scan failure.  Other inputs are still scanned.
    """

    __slots__ = ()

    @property
    def kind(self):
        return "error"

    @property
    def message(self):
        return str(self.error)


def identify(path):
    """
    Return an :class:`ArtifactIdentity` for *path*.

    ``lstat`` gives the identity of the requested path; ``stat`` (and
    ``realpath``) gives the identity of the file that will be read when
    the path is an alias.
    """
    link = os.lstat(path)
    target = os.stat(path)
    return ArtifactIdentity(
        path=os.path.abspath(path),
        resolved_path=os.path.realpath(path),
        device=target.st_dev,
        inode=target.st_ino,
        size=target.st_size,
        is_alias=stat.S_ISLNK(link.st_mode),
        link_device=link.st_dev,
        link_inode=link.st_ino,
    )


def _canonical(path):
    return os.path.abspath(path)


def _is_within(root, path):
    root = _canonical(root)
    path = _canonical(path)
    return path == root or path.startswith(root + os.sep)


def format_path_error(command, path, error):
    """
    Format an input failure using the command line tools' existing style.
    """
    if isinstance(error, ArtifactScopeError):
        path = error.path
        error = error.error
    if getattr(error, "errno", None) == errno.ENOENT:
        detail = "No such file or directory"
    else:
        detail = str(error)
    return "%s: %s: %s" % (command, path, detail)


def artifact_record(artifact):
    """
    Return an auditable, serialisable record for *artifact*.

    The record contains the requested path, the resolved path, the
    device/inode identity of the file that was read, and the approval
    (tree or explicit file) that admitted it.
    """
    identity = artifact.identity
    approval = artifact.approval
    return {
        "path": artifact.path,
        "resolved_path": identity.resolved_path,
        "device": identity.device,
        "inode": identity.inode,
        "size": identity.size,
        "is_alias": identity.is_alias,
        "link_device": identity.link_device,
        "link_inode": identity.link_inode,
        "approval": {
            "kind": approval.kind,
            "path": approval.path,
            "device": approval.identity.device,
            "inode": approval.identity.inode,
        },
    }


def split_approved_file_options(args):
    """
    Split ``--approved-file`` options from positional inputs.

    Returns ``(positional, approved_files)``.  Raises :class:`ValueError`
    when an option has no value.
    """
    positional = []
    approved_files = []
    index = 0
    while index < len(args):
        item = args[index]
        if item in APPROVED_FILE_OPTIONS:
            index += 1
            if index >= len(args):
                raise ValueError("%s requires a path" % (item,))
            approved_files.append(args[index])
        else:
            positional.append(item)
        index += 1
    return positional, approved_files


class ArtifactScope(object):
    """
    An ordered set of approved inputs.

    Call :meth:`approve_tree` and/or :meth:`approve_file`, then iterate
    :meth:`scan`.  Every candidate is checked against the approvals before
    it is read; each result is either an :class:`Artifact` or a
    :class:`ScanError`.
    """

    def __init__(self):
        self._approvals = []

    @property
    def approvals(self):
        return tuple(self._approvals)

    def approve_tree(self, path):
        try:
            info = os.stat(path)
        except _TREE_ERRORS as error:
            raise ArtifactScopeError(path, error)
        if not stat.S_ISDIR(info.st_mode):
            raise ArtifactScopeError(
                path, ValueError("not a directory: %r" % (path,))
            )
        approval = Approval(SOURCE_TREE, path, identify(path))
        self._approvals.append(approval)
        return approval

    def approve_file(self, path):
        try:
            info = os.stat(path)
        except _TREE_ERRORS as error:
            raise ArtifactScopeError(path, error)
        if stat.S_ISDIR(info.st_mode):
            raise ArtifactScopeError(
                path, ValueError("not a file: %r" % (path,))
            )
        approval = Approval(SOURCE_FILE, path, identify(path))
        self._approvals.append(approval)
        return approval

    def approve_input(self, path):
        """
        Approve *path* as a tree when it is a directory, otherwise as an
        explicitly approved single file.  This preserves the historic
        command line behavior for positional arguments.
        """
        if os.path.isdir(path):
            return self.approve_tree(path)
        return self.approve_file(path)

    def approval_for(self, path):
        """
        Return the first approval that covers *path*, or ``None``.

        Tree approvals cover paths by their requested (lexical) location,
        which is the policy that governs an approved alias.
        """
        path = _canonical(path)
        for approval in self._approvals:
            if approval.kind == SOURCE_TREE:
                if _is_within(approval.path, path):
                    return approval
            elif path == _canonical(approval.path):
                return approval
        return None

    def scan(self):
        """
        Yield :class:`Artifact` and :class:`ScanError` values.

        Read errors are reported against the approval they came from and
        do not stop the rest of the scan.
        """
        seen = set()
        for approval in self._approvals:
            if approval.kind == SOURCE_TREE:
                for item in self._scan_tree(approval, seen):
                    yield item
            else:
                for item in self._scan_file(approval, seen):
                    yield item

    def read_path(self, path):
        """
        Check and read one candidate path against the approvals.

        Returns ``None`` for a non-Mach-O file, otherwise an
        :class:`Artifact` or :class:`ScanError`.
        """
        approval = self.approval_for(path)
        if approval is None:
            synthetic = Approval(SOURCE_FILE, path, None)
            return ScanError(
                path, None, synthetic, ScopeViolation(path, synthetic)
            )
        return self._read_artifact(path, approval)

    def _scan_file(self, approval, seen):
        key = _canonical(approval.path)
        if key in seen:
            return
        seen.add(key)
        item = self._read_artifact(approval.path, approval)
        if item is not None:
            yield item

    def _scan_tree(self, approval, seen):
        walk_errors = []
        for root, dirs, files in os.walk(
            approval.path, onerror=walk_errors.append
        ):
            dirs.sort()
            files.sort()
            for filename in files:
                path = os.path.join(root, filename)
                key = _canonical(path)
                if key in seen:
                    continue
                seen.add(key)
                item = self._read_artifact(path, approval)
                if item is not None:
                    yield item
        for error in walk_errors:
            failed = getattr(error, "filename", approval.path)
            yield ScanError(failed, None, approval, error)

    def _read_artifact(self, path, approval):
        effective = self.approval_for(path)
        if effective is None:
            return ScanError(
                path, None, approval, ScopeViolation(path, approval)
            )
        approval = effective
        try:
            identity = identify(path)
        except _FILE_ERRORS as error:
            return ScanError(path, None, approval, error)
        try:
            is_plat = _is_platform_file(path)
        except _FILE_ERRORS as error:
            return ScanError(path, identity, approval, error)
        if is_plat:
            return Artifact(path, identity, approval)
        return None


def _is_platform_file(path):
    from macholib.util import is_platform_file

    return is_platform_file(path, allow_alias=True)


def scan_artifacts(trees=(), approved_files=()):
    """
    Approve *trees* and *approved_files*, then return the scan iterator.
    """
    scope = ArtifactScope()
    for tree in trees:
        scope.approve_tree(tree)
    for path in approved_files:
        scope.approve_file(path)
    return scope.scan()


def iter_platform_artifacts(trees=(), approved_files=()):
    """
    Library entry point: yield identity-bearing artifact records.
    """
    return scan_artifacts(trees=trees, approved_files=approved_files)


def run_scope(inputs, approved_files, callback, error_fp=None, command="macholib"):
    """
    Run the shared CLI boundary.

    *inputs* are positional arguments, each approved as a tree when it is a
    directory and as a single file otherwise.  *approved_files* are
    explicit single-file approvals.  *callback* is called as
    ``callback(fp, artifact)`` only for accepted Mach-O artifacts.  Errors
    are written to *error_fp* and the scan continues with the other
    approved inputs.  Returns the process error status (0 or 1).
    """
    import sys

    if error_fp is None:
        error_fp = sys.stderr
    scope = ArtifactScope()
    err = 0
    for path in inputs:
        try:
            scope.approve_input(path)
        except ArtifactScopeError as error:
            print(format_path_error(command, path, error), file=error_fp)
            err = 1
    for path in approved_files:
        try:
            scope.approve_file(path)
        except ArtifactScopeError as error:
            print(format_path_error(command, path, error), file=error_fp)
            err = 1
    for item in scope.scan():
        if item.kind == "error":
            print(format_path_error(command, item.path, item.error), file=error_fp)
            err = 1
        else:
            try:
                callback(sys.stdout, item)
            except _FILE_ERRORS as error:
                print(
                    format_path_error(command, item.path, error),
                    file=error_fp,
                )
                err = 1
    return err
