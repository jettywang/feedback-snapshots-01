"""Local, reproducible checks for the three Windows registry time sources.

The package builds structurally valid (but minimal) regf hive fixtures with
deterministic FILETIME values, reads them back with python-registry, and
produces a JSON + Markdown evidence report that keeps raw ticks, decoded
precision, cross-second carry, missing values and true zero values apart.
"""

__all__ = ["time_model", "hive_builder", "evidence"]
