"""
Internal helpers for basic commandline tools
"""

from __future__ import absolute_import, print_function

import os
import sys

from macholib.artifacts import (
    ArtifactScope,
    ArtifactScopeError,
    format_path_error,
    run_scope,
    split_approved_file_options,
)


def check_file(fp, path, callback, scope=None):
    """
    Check one file against the artifact scope boundary.

    When *scope* is omitted, *path* is treated as an explicitly approved
    single file.  The callback receives ``(fp, path)`` for Mach-O files,
    matching the historic command line helper contract.
    """
    if scope is None:
        scope = ArtifactScope()
        try:
            scope.approve_file(path)
        except ArtifactScopeError as error:
            print(
                format_path_error(sys.argv[0], path, error), file=sys.stderr
            )
            return 1

    item = scope.read_path(path)
    if item is None:
        return 0
    if item.kind == "error":
        print(
            format_path_error(sys.argv[0], item.path, item.error),
            file=sys.stderr,
        )
        return 1
    callback(fp, item.path)
    return 0


def main(callback, with_artifact=False):
    args = sys.argv[1:]
    name = os.path.basename(sys.argv[0])

    if not args:
        print("Usage: %s filename..." % (name,), file=sys.stderr)
        return 1

    try:
        positional, approved = split_approved_file_options(args)
    except ValueError as error:
        print("%s: %s" % (name, error), file=sys.stderr)
        print("Usage: %s filename..." % (name,), file=sys.stderr)
        return 1

    if not positional and not approved:
        print("Usage: %s filename..." % (name,), file=sys.stderr)
        return 1

    def shim(fp, artifact):
        if with_artifact:
            callback(fp, artifact)
        else:
            callback(fp, artifact.path)

    return run_scope(positional, approved, shim, command=sys.argv[0])
