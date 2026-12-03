from __future__ import annotations

__lazy_modules__ = {"bracex", "fnmatch", "itertools", "packaging.version"}

import dataclasses
import itertools
from enum import StrEnum
from fnmatch import fnmatch

import bracex
from packaging.version import Version

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Self

    from packaging.specifiers import SpecifierSet


@dataclasses.dataclass(frozen=True, kw_only=True)
class SelectorDecision:
    """
    The result of evaluating a :class:`BuildSelector` against one build
    identifier.

    Unlike calling the selector directly (which only returns a bool), this
    records *which* rule decided the outcome, so a review plan can cite the
    build/skip/enable source that excluded a target.
    """

    included: bool
    stage: str
    reason: str
    pattern: str | None = None

    def to_dict(self) -> dict[str, str | bool | None]:
        return {
            "included": self.included,
            "stage": self.stage,
            "reason": self.reason,
            "pattern": self.pattern,
        }


def selector_matches(patterns: str, string: str) -> bool:
    """
    Returns True if `string` is matched by any of the wildcard patterns in
    `patterns`.

    Matching is according to fnmatch, but with shell-like curly brace
    expansion. For example, 'cp{36,37}-*' would match either of 'cp36-*' or
    'cp37-*'.
    """

    patterns_list = patterns.split()
    expanded_patterns = itertools.chain.from_iterable(bracex.expand(p) for p in patterns_list)
    return any(fnmatch(string, pat) for pat in expanded_patterns)


class EnableGroup(StrEnum):
    """
    Groups of build selectors that are not enabled by default.
    """

    CPythonPrerelease = "cpython-prerelease"
    GraalPy = "graalpy"
    PyPy = "pypy"
    PyPyEoL = "pypy-eol"
    PyodideEoL = "pyodide-eol"
    PyodidePrerelease = "pyodide-prerelease"

    @classmethod
    def all_groups(cls) -> frozenset[Self]:
        return frozenset(cls)

    @classmethod
    def parse_option_value(cls, value: str) -> frozenset[Self]:
        """
        Parses a string of space-separated values into a set of EnableGroup
        members. The string may contain group names or "all".
        """
        result = set()
        for group in value.strip().split():
            if group == "all":
                return cls.all_groups()
            try:
                result.add(cls(group))
            except ValueError:
                msg = f"Unknown enable group: {group}"
                raise ValueError(msg) from None
        return frozenset(result)


@dataclasses.dataclass(frozen=True, kw_only=True)
class BuildSelector:
    """
    This class holds a set of build/skip patterns. You call an instance with a
    build identifier, and it returns True if that identifier should be
    included. Only call this on valid identifiers, ones that have at least 2
    numeric digits before the first dash.
    """

    build_config: str
    skip_config: str
    requires_python: SpecifierSet | None = None
    enable: frozenset[EnableGroup] = frozenset()

    def __call__(self, build_id: str) -> bool:
        return self.explain(build_id).included

    def explain(self, build_id: str) -> SelectorDecision:
        """
        Evaluate this selector for ``build_id`` and return the decision with
        the exact rule that included or excluded it.

        The checks are performed in the same order as ``__call__``; the
        boolean result is derived from the returned decision.
        """
        # Filter build selectors by python_requires if set
        if self.requires_python is not None:
            py_ver_str = build_id.split("-", maxsplit=1)[0].split("_", maxsplit=1)[0]
            py_ver_str = py_ver_str.removesuffix("t")
            major = int(py_ver_str[2])
            minor = int(py_ver_str[3:])
            version = Version(f"{major}.{minor}.99")
            if not self.requires_python.contains(version):
                return SelectorDecision(
                    included=False,
                    stage="requires_python",
                    reason=(
                        f"{build_id} targets Python {major}.{minor}, which is outside "
                        f"the requires-python constraint {self.requires_python}"
                    ),
                    pattern=str(self.requires_python),
                )

        # filter out groups that are not enabled
        if EnableGroup.CPythonPrerelease not in self.enable and fnmatch(build_id, "cp316*"):
            return SelectorDecision(
                included=False,
                stage="enable_group",
                reason=(
                    f"{build_id} is a CPython prerelease build; the "
                    f"{EnableGroup.CPythonPrerelease.value!r} enable group is not enabled"
                ),
                pattern="cp316*",
            )
        is_pypy_eol = fnmatch(build_id, "pp3?-*") or fnmatch(build_id, "pp310-*")
        is_pypy = fnmatch(build_id, "pp*") and not is_pypy_eol
        if EnableGroup.PyPy not in self.enable and is_pypy:
            return SelectorDecision(
                included=False,
                stage="enable_group",
                reason=f"{build_id} is a PyPy build; the {EnableGroup.PyPy.value!r} enable group is not enabled",
                pattern="pp*",
            )
        if EnableGroup.PyPyEoL not in self.enable and is_pypy_eol:
            return SelectorDecision(
                included=False,
                stage="enable_group",
                reason=(
                    f"{build_id} is an end-of-life PyPy build; the "
                    f"{EnableGroup.PyPyEoL.value!r} enable group is not enabled"
                ),
                pattern="pp3?-*",
            )
        if EnableGroup.GraalPy not in self.enable and fnmatch(build_id, "gp*"):
            return SelectorDecision(
                included=False,
                stage="enable_group",
                reason=f"{build_id} is a GraalPy build; the {EnableGroup.GraalPy.value!r} enable group is not enabled",
                pattern="gp*",
            )
        if EnableGroup.PyodideEoL not in self.enable and fnmatch(build_id, "cp312-pyodide_*"):
            return SelectorDecision(
                included=False,
                stage="enable_group",
                reason=(
                    f"{build_id} is an end-of-life Pyodide build; the "
                    f"{EnableGroup.PyodideEoL.value!r} enable group is not enabled"
                ),
                pattern="cp312-pyodide_*",
            )

        should_build = selector_matches(self.build_config, build_id)
        if not should_build:
            return SelectorDecision(
                included=False,
                stage="build_pattern",
                reason=f"{build_id} does not match the build selector {self.build_config!r}",
                pattern=self.build_config,
            )

        should_skip = selector_matches(self.skip_config, build_id)
        if should_skip:
            return SelectorDecision(
                included=False,
                stage="skip_pattern",
                reason=f"{build_id} matches the skip selector {self.skip_config!r}",
                pattern=self.skip_config,
            )

        return SelectorDecision(
            included=True,
            stage="matched",
            reason=(
                f"{build_id} matches build selector {self.build_config!r} and does not "
                f"match skip selector {self.skip_config!r}"
            ),
            pattern=self.build_config,
        )

    def options_summary(self) -> dict[str, str | list[str]]:
        return {
            "build_config": self.build_config,
            "skip_config": self.skip_config,
            "requires_python": str(self.requires_python),
            "enable": sorted(group.value for group in self.enable),
        }


@dataclasses.dataclass(frozen=True, kw_only=True)
class TestSelector:
    """
    A build selector that can only skip tests according to a skip pattern.
    """

    skip_config: str

    def __call__(self, build_id: str) -> bool:
        should_skip = selector_matches(self.skip_config, build_id)
        return not should_skip

    def options_summary(self) -> dict[str, str]:
        return {"skip_config": self.skip_config}
