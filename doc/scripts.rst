Command-line tools
==================

python -m macholib find
-----------------------

Usage::

        $ python -mmacholib find dir...

Print the paths of all MachO binaries
in the specified directories.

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

Prints information about all architectures in a
Mach-O file as well as all libraries it links
to.

python -m macholib versions
---------------------------

Usage::

        $ python -mmacholib versions file...

Print the platform and minimum-version declarations of every slice
in the specified Mach-O files.

Each slice is reported separately.  For every ``LC_BUILD_VERSION`` and
``LC_VERSION_MIN_*`` load command the report keeps the command name,
its index in the load-command list, the platform, the minimum system
version and the SDK version.  Each slice is classified as
``build-version-only``, ``version-min-only``, ``confirmed-same``,
``conflict`` or ``no-declaration``.

When both forms are present but disagree, the report keeps both
declarations.  A difference in the minimum system version is routed to
``device-compatibility-check``; a difference in platform or SDK is
routed to ``release-engineer-explanation``.  The command only reads the
file.
