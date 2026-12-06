"""New-style package: version is provided dynamically by setuptools_scm."""

from ._version import __version__, __version_tuple__  # noqa: F401

__all__ = ["__version__", "__version_tuple__"]
