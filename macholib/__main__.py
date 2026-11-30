from __future__ import absolute_import, print_function

import os
import sys

from macholib import macho_dump, macho_standalone
from macholib.artifacts import run_scope, split_approved_file_options
from macholib.util import is_platform_file

gCommand = None


def check_file(fp, path, callback):
    if not os.path.exists(path):
        print("%s: %s: No such file or directory" % (gCommand, path), file=sys.stderr)
        return 1

    try:
        is_plat = is_platform_file(path)

    except IOError as msg:
        print("%s: %s: %s" % (gCommand, path, msg), file=sys.stderr)
        return 1

    else:
        if is_plat:
            callback(fp, path)
    return 0


def walk_tree(callback, paths, approved_files=(), with_artifact=False):
    """
    Walk approved input trees and explicitly approved single files.

    The scope check happens in :func:`macholib.artifacts.run_scope`, which
    is shared with the library entry points.  The callback receives
    ``(fp, path)`` for each accepted Mach-O file, or ``(fp, artifact)``
    when *with_artifact* is true so callers can audit the identity and
    approval behind the path.
    """

    def shim(fp, artifact):
        if with_artifact:
            callback(fp, artifact)
        else:
            callback(fp, artifact.path)

    return run_scope(
        paths,
        approved_files,
        shim,
        command=gCommand or sys.argv[0],
    )


def print_usage(fp):
    print("Usage:", file=fp)
    print("  python -mmacholib [help|--help]", file=fp)
    print("  python -mmacholib dump FILE ...", file=fp)
    print("  python -mmacholib find DIR ...", file=fp)
    print("  python -mmacholib standalone DIR ...", file=fp)


def main():
    global gCommand
    if len(sys.argv) < 3:
        print_usage(sys.stderr)
        sys.exit(1)

    gCommand = sys.argv[1]

    try:
        positional, approved = split_approved_file_options(sys.argv[2:])
    except ValueError as error:
        print("%s: %s" % (sys.argv[0], error), file=sys.stderr)
        print_usage(sys.stderr)
        sys.exit(1)

    if gCommand == "dump":
        err = walk_tree(macho_dump.print_file, positional, approved)
        sys.exit(err)

    elif gCommand == "find":
        err = walk_tree(lambda fp, path: print(path, file=fp), positional, approved)
        sys.exit(err)

    elif gCommand == "standalone":
        for dn in positional:
            macho_standalone.standaloneApp(dn)

    elif gCommand in ("help", "--help"):
        print_usage(sys.stdout)
        sys.exit(0)

    else:
        print_usage(sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
