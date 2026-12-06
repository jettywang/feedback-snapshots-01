#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Shared acceptance scenario for the offline baseline check.

Two real, read-only hive sources are built with the same symbolic paths but
different collection scopes:

* ``collector-full`` covers ``SOFTWARE\\Baseline`` completely.  Every rule
  path is inside its declared scope, so a raw not-found is a *confirmed*
  absence and the baseline default applies.
* ``collector-partial`` only collected ``SOFTWARE\\Baseline\\Settings``.
  The shared telemetry/absent-policy paths are not in its scope, so the same
  raw "missing" observation must be classified as ``not_covered`` and sent
  to review -- the full source's absent conclusion must never be reused.

A third actor is a failure double whose already-located value raises while
parsing, producing the ``unreadable`` review state.

The same constants are used by ``tests/test_baseline_check.py`` and by
``samples/baseline_check_demo.py`` so the demonstration and the verification
exercise one identical scenario.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from Registry import Registry, RegistryParse
from Registry.BaselineCheck import CoverageScope

from baseline_hive_factory import write_hive_file

SOURCE_FULL = "collector-full"
SOURCE_PARTIAL = "collector-partial"
SOURCE_FAULT = "failure-double"

PATH_SETTINGS = r"SOFTWARE\Baseline\Settings"
PATH_TELEMETRY = r"SOFTWARE\Baseline\Optional\Telemetry"
PATH_ABSENT_KEY = r"SOFTWARE\Baseline\AbsentPolicy\Thing"

#: Rules shared by every source.  ``default`` is the baseline default used
#: only for a confirmed absence inside a covered scope.
RULE_DICTS = [
    {
        "id": "zero-dword",
        "path": PATH_SETTINGS,
        "value": "RequireZero",
        "default": 1,
        "expected": 0,
        "operator": "equals",
        "description": "存在的 DWORD 0 是实际值，必须读出 0，不能按缺项套用默认 1。",
    },
    {
        "id": "empty-string",
        "path": PATH_SETTINGS,
        "value": "EmptyMessage",
        "default": "Default security notice",
        "expected": "",
        "operator": "equals",
        "description": "存在的空字符串是实际值，必须读出 ''，不能套用非空默认文案。",
    },
    {
        "id": "present-dword",
        "path": PATH_SETTINGS,
        "value": "FeatureEnabled",
        "default": 0,
        "expected": 1,
        "operator": "equals",
        "description": "普通存在的 DWORD 1 正常读取并判定合规。",
    },
    {
        "id": "missing-value",
        "path": PATH_TELEMETRY,
        "value": "TelemetryLevel",
        "default": 3,
        "expected": 3,
        "operator": "equals",
        "description": (
            "同一符号项：完整来源中键存在但值确实未登记 -> 采用基线默认 3；"
            "局部来源未采集该分支 -> 送复核，不得复用完整来源的缺项结论。"
        ),
    },
    {
        "id": "missing-key",
        "path": PATH_ABSENT_KEY,
        "value": "Enabled",
        "default": 1,
        "expected": 1,
        "operator": "equals",
        "description": "覆盖范围内整个目标键缺失 -> 确认缺项并采用默认；范围外 -> 复核。",
    },
]

FULL_COVERAGE = CoverageScope(
    prefixes=[r"SOFTWARE\Baseline"],
    note="完整采集：SOFTWARE\\Baseline 子树已完成遍历",
)

PARTIAL_COVERAGE = CoverageScope(
    prefixes=[r"SOFTWARE\Baseline\Settings"],
    note="局部采集：仅导出 SOFTWARE\\Baseline\\Settings 分支",
)

#: Full view: contains the Settings values (0 / "" / 1), the Telemetry key
#: without the TelemetryLevel value, and the AbsentPolicy key without the
#: Thing subkey.
FULL_TREE = {
    "BASECHECK": {
        "subkeys": {
            "SOFTWARE": {
                "subkeys": {
                    "Baseline": {
                        "subkeys": {
                            "Settings": {
                                "values": {
                                    "RequireZero": ("dword", 0),
                                    "EmptyMessage": ("sz", ""),
                                    "FeatureEnabled": ("dword", 1),
                                    "InfoLabel": ("sz", "baseline"),
                                },
                            },
                            "Optional": {
                                "subkeys": {
                                    "Telemetry": {
                                        "values": {"KeepThis": ("sz", "present-record")},
                                    },
                                }
                            },
                            "AbsentPolicy": {
                                "values": {"PolicyHolder": ("dword", 9)},
                            },
                        }
                    }
                }
            }
        }
    }
}

#: Partial view: the collector only captured the Settings branch.  The
#: Optional / AbsentPolicy branches are absent from the hive itself.
PARTIAL_TREE = {
    "BASECHECK": {
        "subkeys": {
            "SOFTWARE": {
                "subkeys": {
                    "Baseline": {
                        "subkeys": {
                            "Settings": {
                                "values": {
                                    "RequireZero": ("dword", 0),
                                    "EmptyMessage": ("sz", ""),
                                    "FeatureEnabled": ("dword", 1),
                                },
                            }
                        }
                    }
                }
            }
        }
    }
}


@dataclass
class ScenarioFiles:
    full_hive: str
    partial_hive: str


def write_scenario(directory: str) -> ScenarioFiles:
    """Write the two offline read-only hive sources into ``directory``."""
    full_path = os.path.join(directory, "source-full-scope.hive")
    partial_path = os.path.join(directory, "source-partial-scope.hive")
    write_hive_file(full_path, FULL_TREE, root_name="BASECHECK")
    write_hive_file(partial_path, PARTIAL_TREE, root_name="BASECHECK")
    return ScenarioFiles(full_hive=full_path, partial_hive=partial_path)


# ---------------------------------------------------------------------------
# Failure doubles: a located value whose parse read raises.
# ---------------------------------------------------------------------------

class FailingValueDouble(object):
    """A RegistryValue-like double whose ``value()`` fails at parse time."""

    def __init__(self, name: str, error: BaseException) -> None:
        self._name = name
        self._error = error

    def name(self) -> str:
        return self._name

    def value_type_str(self) -> str:
        return "RegSZ"

    def value(self, overrun: int = 0):
        raise self._error


class LocatedKeyDouble(object):
    """A RegistryKey-like double that locates values from a mapping."""

    def __init__(self, path: str, values: dict) -> None:
        self._path = path
        self._values = {name.lower(): value for name, value in values.items()}
        self.open_calls = []

    def path(self) -> str:
        return self._path

    def value(self, name: str):
        key = (name or "").lower()
        if key in self._values:
            return self._values[key]
        raise Registry.RegistryValueNotFoundException(
            self._path + " : " + name
        )


class FailureSourceDouble(object):
    """Offline source double: the Settings key/value is located but the
    designated value raises ``RegistryParse.ParseException`` while parsing."""

    source_id = SOURCE_FAULT

    def __init__(self, fault_path: str = PATH_SETTINGS,
                 fault_value: str = "EmptyMessage") -> None:
        self.fault_path = fault_path
        self.fault_value = fault_value
        self.coverage = CoverageScope(prefixes=[fault_path])
        self.open_paths = []
        self._parse_error = RegistryParse.ParseException(
            "simulated current-parser failure on located VK record"
        )

    def open_key(self, path: str):
        self.open_paths.append(path)
        if path.replace("/", "\\").strip("\\").lower() == self.fault_path.lower():
            return LocatedKeyDouble(
                path,
                {self.fault_value: FailingValueDouble(self.fault_value, self._parse_error)},
            )
        raise Registry.RegistryKeyNotFoundException(path)


class FaultInjectingValueWrapper(object):
    """Wraps a real :class:`Registry.RegistryValue` and fails only on read."""

    def __init__(self, real_value, error: BaseException) -> None:
        self._real = real_value
        self._error = error

    def name(self):
        return self._real.name()

    def value_type(self):
        return self._real.value_type()

    def value_type_str(self):
        return self._real.value_type_str()

    def value(self, overrun: int = 0):
        raise self._error


class FaultInjectingKeyWrapper(object):
    """Wraps a real RegistryKey; one named value is replaced by a failing double."""

    def __init__(self, real_key: Registry.RegistryKey, fault_value: str,
                 error: BaseException) -> None:
        self._real_key = real_key
        self._fault_value = fault_value
        self._error = error

    def path(self) -> str:
        return self._real_key.path()

    def name(self) -> str:
        return self._real_key.name()

    def value(self, name: str):
        real_value = self._real_key.value(name)
        if (name or "").lower() == self._fault_value.lower():
            return FaultInjectingValueWrapper(real_value, self._error)
        return real_value


class FaultInjectingSource(object):
    """Source wrapper over a real hive source that injects one parse failure
    after the real ``Registry.open`` and value location have succeeded."""

    def __init__(self, inner, fault_path: str = PATH_SETTINGS,
                 fault_value: str = "EmptyMessage",
                 error: Optional[BaseException] = None) -> None:
        self._inner = inner
        self.source_id = getattr(inner, "source_id", SOURCE_FAULT) + "-injected-fault"
        self.coverage = getattr(inner, "coverage", CoverageScope())
        self.fault_path = fault_path
        self.fault_value = fault_value
        self._error = error or RegistryParse.ParseException(
            "injected parser failure on located value"
        )

    def open_key(self, path: str):
        key = self._inner.open_key(path)
        if path.replace("/", "\\").strip("\\").lower() == self.fault_path.lower():
            return FaultInjectingKeyWrapper(key, self.fault_value, self._error)
        return key
