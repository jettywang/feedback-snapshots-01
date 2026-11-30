Command-line tools
==================

python -m macholib find
-----------------------

Usage::

        $ python -mmacholib find dir...
        $ python -mmacholib find --approved-file path
        $ python -mmacholib find dir... --approved-file path...

Print the paths of all MachO binaries in the specified directories and
explicitly approved files. Directories are walked recursively; an
explicit file is checked against its own approval only. See
:mod:`macholib.artifacts` for the shared scope boundary and the identity
and approval recorded for every accepted artifact.

python -m macholib standalone
-----------------------------

Usage::

        $ python -m macholib standalone appbundle...

Convert one or more application bundles into
standalone bundles. That is, copy all non-system
shared libraries and frameworks used by the bundle
into the bundle and rewrite load commands.

python -mmacholib dump
----------------------

Usage::

        $ python -mmacholib dump dir...
        $ python -mmacholib dump --approved-file path

Prints information about all architectures in a
Mach-O file as well as all libraries it links
to. Directories and explicitly approved files go through the same
:mod:`macholib.artifacts` scope check as ``find``.
