# ruff: noqa: RUF001  # 中文审批结论与诊断文案有意使用全角标点
"""Target-registry admission replay built on dep-logic's environment model.

This module is the executable companion to
``docs/target-environment-integration.md``.  It separates three provenance
channels that dep-logic exposes through ``EnvSpec``:

1. process self-check  -> ``EnvSpec.current()`` / ``packaging`` default env,
   sampled from the live interpreter.  Diagnostics only.
2. build selection     -> ``EnvSpec.wheel_compatibility()`` is a pure
   function of an ``EnvSpec`` + wheel filename.  For delivery it must be fed
   the *target registry* record, never the builder's self-detected spec.
3. target deployment   -> the approval gate evaluates PEP 508 markers against
   a CLOSED environment built only from registered target fields, cross-checks
   tags vs markers vs the selected artifact, and fails explicitly when a
   required target condition is missing.

The replay matrix is two virtual hosts (H1 linux x86_64, H2 windows amd64)
times two target records (FULL and MISSING-PLATFORM).  Decision sets must be
identical on both hosts; host values only drive the diagnostic raw-marker
column and the documented host-fill counterexample.

Run from the repository root::

    .venv/bin/python docs/replay/admission.py

The script writes ``replay-report.json``, ``license-manifest.json`` and
``replay-report.md`` next to this file (in ``out/``) and exits non-zero if
the host-invariance contract or any cross-check fails.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import packaging.markers as packaging_markers  # noqa: E402

from dep_logic.markers import parse_marker  # noqa: E402
from dep_logic.markers.single import SingleMarker  # noqa: E402
from dep_logic.specifiers import parse_version_specifier  # noqa: E402
from dep_logic.tags import Platform  # noqa: E402
from dep_logic.tags import os as osmod  # noqa: E402
from dep_logic.tags.platform import Arch, PlatformError  # noqa: E402
from dep_logic.tags.tags import EnvSpec, parse_wheel_tags  # noqa: E402

REPLAY_DIR = Path(__file__).resolve().parent
OUT_DIR = REPLAY_DIR / "out"
CATALOG_PATH = REPLAY_DIR / "catalog.json"

CAPITALIZED_IMPLEMENTATION = {
    "cpython": "CPython",
    "pypy": "PyPy",
    "pyston": "Pyston",
}
SHORT_IMPLEMENTATION = {"cpython": "cp", "pypy": "pp", "pyston": "pt"}

# Marker variables that the target registry is allowed to supply.  Anything
# else (kernel release/version, implementation version, extras ...) has no
# field in the target registration and must resolve to UNKNOWN, never to a
# host default.
TARGET_REGISTERED_MARKER_VARS = frozenset(
    {
        "python_version",
        "python_full_version",
        "os_name",
        "sys_platform",
        "platform_machine",
        "platform_system",
        "implementation_name",
        "platform_python_implementation",
    }
)

DECISION_ALLOW = "ALLOW"
DECISION_DEGRADED = "DEGRADED_ALLOW"
DECISION_REJECT = "REJECT"
DECISION_PENDING = "PENDING"
DECISION_BLOCKED = "BLOCKED_TARGET"

ADMITTED_DECISIONS = {DECISION_ALLOW, DECISION_DEGRADED}

EXPECTED_FULL_ALLOW = {
    "depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl",
    "depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl",
    "depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl",
    "depdemo-1.0.0-py3-none-any.whl",
    "depdemo-1.0.0-py311-none-any.whl",
    "depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl",
}
EXPECTED_MISSING_PLATFORM_ADMITTED = {
    "depdemo-1.0.0-py3-none-any.whl",
    "depdemo-1.0.0-py311-none-any.whl",
}


# ---------------------------------------------------------------------------
# Scenario definitions: two virtual debug/build hosts and two target records.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VirtualHost:
    """A simulated host whose values are detected locally and never decide."""

    host_id: str
    label: str
    platform: Platform
    implementation: str
    gil_disabled: bool
    python_full_version: str
    marker_environment: dict[str, str]

    def env_spec(self) -> EnvSpec:
        return EnvSpec.from_spec(
            f"=={self.python_full_version}",
            str(self.platform),
            self.implementation,
            self.gil_disabled,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "label": self.label,
            "source": "virtual-host-profile",
            "platform_registry_string": str(self.platform),
            "implementation": self.implementation,
            "gil_disabled": self.gil_disabled,
            "python_full_version": self.python_full_version,
            "marker_environment": dict(self.marker_environment),
        }


HOST_H1 = VirtualHost(
    host_id="H1",
    label="H1 虚拟构建宿主：Linux manylinux_2_28 x86_64 / CPython 3.11.9",
    platform=Platform(osmod.Manylinux(2, 28), Arch.X86_64),
    implementation="cpython",
    gil_disabled=False,
    python_full_version="3.11.9",
    marker_environment={
        "implementation_name": "cpython",
        "implementation_version": "3.11.9",
        "os_name": "posix",
        "platform_machine": "x86_64",
        "platform_release": "6.8.0-45-generic",
        "platform_system": "Linux",
        "platform_version": "#45-Ubuntu SMP",
        "python_full_version": "3.11.9",
        "platform_python_implementation": "CPython",
        "python_version": "3.11",
        "sys_platform": "linux",
    },
)

HOST_H2 = VirtualHost(
    host_id="H2",
    label="H2 虚拟调试宿主：Windows 10 amd64 / CPython 3.11.9",
    platform=Platform(osmod.Windows(), Arch.X86_64),
    implementation="cpython",
    gil_disabled=False,
    python_full_version="3.11.9",
    marker_environment={
        "implementation_name": "cpython",
        "implementation_version": "3.11.9",
        "os_name": "nt",
        "platform_machine": "AMD64",
        "platform_release": "10.0.19045",
        "platform_system": "Windows",
        "platform_version": "10.0.19045",
        "python_full_version": "3.11.9",
        "platform_python_implementation": "CPython",
        "python_version": "3.11",
        "sys_platform": "win32",
    },
)

VIRTUAL_HOSTS: tuple[VirtualHost, ...] = (HOST_H1, HOST_H2)


@dataclass(frozen=True)
class TargetRecord:
    """The authoritative target environment description held by approval."""

    target_id: str
    label: str
    requires_python: str | None
    platform: str | None
    implementation: str | None
    gil_disabled: bool | None
    missing_condition: str | None = None

    def env_spec(self) -> EnvSpec:
        if not self.requires_python:
            raise ValueError("target requires_python is not registered")
        return EnvSpec.from_spec(
            self.requires_python,
            self.platform,
            self.implementation,
            False if self.gil_disabled is None else self.gil_disabled,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "label": self.label,
            "source": "target-registry",
            "requires_python": self.requires_python,
            "platform": self.platform,
            "implementation": self.implementation,
            "gil_disabled": self.gil_disabled,
            "missing_condition": self.missing_condition,
        }


TARGET_FULL = TargetRecord(
    target_id="T-FULL-linux-x64-py311",
    label="完整目标：manylinux_2_28_x86_64 + CPython 3.11.9 + GIL",
    requires_python="==3.11.9",
    platform="manylinux_2_28_x86_64",
    implementation="cpython",
    gil_disabled=False,
)

TARGET_MISSING_PLATFORM = TargetRecord(
    target_id="T-MISSING-PLATFORM-linux-x64-py311",
    label="缺一个兼容性条件的目标：未登记 platform（其余字段完整）",
    requires_python="==3.11.9",
    platform=None,
    implementation="cpython",
    gil_disabled=False,
    missing_condition="platform",
)

TARGETS: tuple[TargetRecord, ...] = (TARGET_FULL, TARGET_MISSING_PLATFORM)


# ---------------------------------------------------------------------------
# Stage 1: live process self-check (real host, diagnostics only).
# ---------------------------------------------------------------------------


def process_self_check() -> dict[str, Any]:
    """Sample the actual running process via dep-logic's host detectors."""
    spec = EnvSpec.current()
    default_env = packaging_markers.default_environment()
    platform = spec.platform
    return {
        "stage": "process_self_check",
        "source": "live-process-sampling",
        "inputs_used": [
            "sys.version_info / sys.version",
            "sysconfig.get_platform()",
            "packaging._manylinux/_musllinux 版本探测",
            "platform.mac_ver()（macOS）",
            "platform.python_implementation() 与 sysconfig Py_GIL_DISABLED",
            "packaging.markers.default_environment()",
        ],
        "python_executable": sys.executable,
        "python_version": sys.version.split()[0],
        "env_spec": spec.as_dict(),
        "env_spec_string": str(spec),
        "env_spec_markers": spec.markers(),
        "env_spec_markers_note": (
            "EnvSpec.markers() 对与当前进程同类同架构的平台短路返回 {}；"
            "此处缺少 platform_* 键正是宿主底图渗漏的入口证据。"
        ),
        "compatible_platform_tags_head": (
            platform.compatible_tags[:12] if platform is not None else []
        ),
        "packaging_default_environment": {
            key: default_env.get(key)
            for key in (
                "python_version",
                "python_full_version",
                "implementation_name",
                "implementation_version",
                "os_name",
                "sys_platform",
                "platform_system",
                "platform_machine",
                "platform_release",
                "platform_version",
                "platform_python_implementation",
            )
        },
        "decision_role": "diagnostic-only; 不得作为任何待部署目标的选件依据",
    }


def platform_string_contract_probe() -> list[dict[str, Any]]:
    """Show why registry strings must use dep-logic's canonical spelling."""
    probes = [
        "manylinux_2_28_x86_64",
        "manylinux_2_17_aarch64",
        "macos_13_0_arm64",
        "macos_x86_64",
        "windows_amd64",
        "alpine",
        "linux",
        "macosx_13_0_arm64",
        "win_amd64",
    ]
    results: list[dict[str, Any]] = []
    for raw in probes:
        entry: dict[str, Any] = {"registered_string": raw}
        try:
            parsed = Platform.parse(raw)
            entry.update(
                {
                    "parsed_canonical": str(parsed),
                    "os_class": type(parsed.os).__name__,
                    "arch": str(parsed.arch),
                    "marker_sys_platform": parsed.sys_platform,
                    "marker_platform_system": parsed.platform_system,
                    "marker_platform_machine": parsed.platform_machine,
                    "compatible_tag_count": len(parsed.compatible_tags),
                }
            )
        except PlatformError as exc:
            entry["raises"] = f"PlatformError: {exc}"
        results.append(entry)
    return results


# ---------------------------------------------------------------------------
# Target registry validation and the closed marker environment.
# ---------------------------------------------------------------------------


def validate_target(target: TargetRecord) -> list[dict[str, str]]:
    """Return explicit registry issues; empty list means fully registrable."""
    issues: list[dict[str, str]] = []
    if not target.requires_python:
        issues.append(
            {
                "field": "requires_python",
                "severity": "hard",
                "action": "拒绝审批：登记表必须给出 PEP 440 规范；空串会被 "
                "parse_version_specifier('') 解析为任意版本 RangeSpecifier。",
            }
        )
    else:
        try:
            parse_version_specifier(target.requires_python)
        except Exception as exc:
            issues.append(
                {
                    "field": "requires_python",
                    "severity": "hard",
                    "action": f"规范无法解析: {exc}",
                }
            )
    if not target.platform:
        issues.append(
            {
                "field": "platform",
                "severity": "missing-condition",
                "action": "平台相关工件不可验证；仅纯 any 工件可降级放行，"
                "其余 REJECT/PENDING，禁止用宿主平台补齐。",
            }
        )
    else:
        try:
            Platform.parse(target.platform)
        except PlatformError as exc:
            issues.append(
                {
                    "field": "platform",
                    "severity": "hard",
                    "action": f"平台字符串不符合登记规范: {exc}",
                }
            )
    if not target.implementation:
        issues.append(
            {
                "field": "implementation",
                "severity": "missing-condition",
                "action": "ABI 相关工件不可验证；cp/py/pp 标签与 "
                "implementation_name marker 一律按缺字段处理。",
            }
        )
    elif target.implementation not in CAPITALIZED_IMPLEMENTATION:
        issues.append(
            {
                "field": "implementation",
                "severity": "hard",
                "action": "只允许 cpython/pypy/pyston。",
            }
        )
    if target.implementation == "cpython" and target.gil_disabled is None:
        issues.append(
            {
                "field": "gil_disabled",
                "severity": "missing-condition",
                "action": "free-threaded 目标必须显式登记 true/false；"
                "EnvSpec.from_spec 默认 false，不能把未填交给默认值。",
            }
        )
    return issues


def exact_pin_version(spec: Any) -> Any | None:
    minimum = getattr(spec, "min", None)
    maximum = getattr(spec, "max", None)
    if minimum is not None and minimum == maximum:
        return minimum
    return None


def declared_marker_environment(target: TargetRecord) -> dict[str, str]:
    """Build the closed PEP 508 environment from target facts only.

    No ``default_environment()`` base, no host sampling, no
    ``EnvSpec.markers()`` (whose ``is_current()`` short-circuit can drop
    platform keys).
    """
    env: dict[str, str] = {}
    if target.requires_python:
        pinned = exact_pin_version(parse_version_specifier(target.requires_python))
        if pinned is not None:
            env["python_version"] = f"{pinned.major}.{pinned.minor}"
            env["python_full_version"] = str(pinned)
    if target.platform:
        platform = Platform.parse(target.platform)
        env.update(
            {
                "os_name": platform.os_name,
                "sys_platform": platform.sys_platform,
                "platform_machine": platform.platform_machine,
                "platform_system": platform.platform_system,
            }
        )
    if target.implementation:
        env.update(
            {
                "implementation_name": target.implementation,
                "platform_python_implementation": CAPITALIZED_IMPLEMENTATION[
                    target.implementation
                ],
            }
        )
    return env


def marker_variable_names(marker: Any) -> set[str]:
    if isinstance(marker, SingleMarker):
        return {marker.name}
    names: set[str] = set()
    for child in getattr(marker, "markers", ()):  # MultiMarker / MarkerUnion
        names |= marker_variable_names(child)
    return names


def guarded_marker_verdict(
    expression: str | None, target: TargetRecord
) -> dict[str, Any]:
    """Evaluate a artifact marker against the closed target environment."""
    if expression is None:
        return {
            "status": "NONE",
            "expression": None,
            "variables": [],
            "unregistered_variables": [],
            "missing_variables": [],
            "value": None,
            "environment_used": declared_marker_environment(target),
        }
    marker = parse_marker(expression)
    names = sorted(marker_variable_names(marker))
    env = declared_marker_environment(target)
    unregistered = sorted(set(names) - TARGET_REGISTERED_MARKER_VARS)
    missing = sorted((set(names) & TARGET_REGISTERED_MARKER_VARS) - set(env))
    if unregistered or missing:
        return {
            "status": "UNKNOWN",
            "expression": expression,
            "variables": names,
            "unregistered_variables": unregistered,
            "missing_variables": missing,
            "value": None,
            "environment_used": env,
        }
    value = bool(marker.evaluate(env, context="requirement"))
    return {
        "status": "PASS" if value else "FAIL",
        "expression": expression,
        "variables": names,
        "unregistered_variables": [],
        "missing_variables": [],
        "value": value,
        "environment_used": env,
    }


def host_raw_marker_verdict(expression: str | None, host: VirtualHost) -> str:
    """Diagnostic only: evaluate the marker with a virtual host's snapshot."""
    if expression is None:
        return "NONE"
    marker = parse_marker(expression)
    return (
        "PASS"
        if marker.evaluate(dict(host.marker_environment), context="requirement")
        else "FAIL"
    )


# ---------------------------------------------------------------------------
# Stage 2/3: tag gate (closed policy) + library rank + mutual cross-check.
# ---------------------------------------------------------------------------


def platform_family(tag: str) -> str:
    if tag == "any":
        return "any"
    if tag.startswith(("manylinux", "musllinux", "linux")):
        return "linux"
    if tag.startswith("win"):
        return "win32"
    if tag.startswith(("macosx", "macos")):
        return "darwin"
    return "unknown"


def closed_tag_gate(target: TargetRecord, filename: str) -> dict[str, Any]:
    """Independent closed-world tag check with explicit missing-field policy.

    The semantics mirror ``EnvSpec._evaluate_python/_evaluate_platform`` but
    treat an unregistered target dimension as a policy failure instead of the
    library's ``None``/``-1`` "unconstrained" sentinel.
    """
    python_tags, abi_tags, platform_tags = parse_wheel_tags(filename)
    detail: dict[str, Any] = {
        "python_tags": python_tags,
        "abi_tags": abi_tags,
        "platform_tags": platform_tags,
    }
    if not target.requires_python:
        return {"ok": False, "reason": "requires_python 未登记（硬缺失）", **detail}

    requires_python = parse_version_specifier(target.requires_python)
    reasons: list[str] = []
    python_abi_ok = False

    for python_tag in python_tags:
        implementation_code, major_digits, minor = (
            python_tag[:2],
            python_tag[2:3],
            python_tag[3:],
        )
        if not major_digits.isdigit():
            reasons.append(f"非法 python 标签 {python_tag!r}")
            continue
        if implementation_code != "py":
            if target.implementation is None:
                reasons.append(
                    f"implementation 未登记，无法验证 python 标签 {python_tag}"
                )
                continue
            if implementation_code != SHORT_IMPLEMENTATION[target.implementation]:
                reasons.append(
                    f"python 标签 {python_tag} 与登记实现 {target.implementation} 不符"
                )
                continue
        wheel_range = (
            parse_version_specifier(f"=={major_digits}.{minor}.*")
            if minor
            else parse_version_specifier(f"=={major_digits}.*")
        )
        if (wheel_range & requires_python).is_empty():
            reasons.append(
                f"python 标签 {python_tag} 落在 {target.requires_python} 之外"
            )
            continue

        for abi_tag in abi_tags:
            abi_impl = (
                abi_tag.split("_", 1)[0]
                .replace("pypy", "pp")
                .replace("pyston", "pt")
                .lower()
            )
            if abi_impl in ("abi3", "abi3t"):
                if implementation_code != "cp":
                    reasons.append(f"abi {abi_tag} 需要 cp python 标签")
                    continue
                if target.implementation is None or target.implementation != "cpython":
                    reasons.append(f"abi {abi_tag} 与登记实现不匹配或实现缺失")
                    continue
                if target.gil_disabled is None:
                    reasons.append(f"gil_disabled 未登记，无法判定 abi {abi_tag}")
                    continue
                if target.gil_disabled != (abi_impl == "abi3t"):
                    reasons.append(
                        f"abi {abi_tag} 与 gil_disabled={target.gil_disabled} 冲突"
                    )
                    continue
            elif abi_impl != "none":
                if target.implementation is None:
                    reasons.append(f"implementation 未登记，无法验证 abi {abi_tag}")
                    continue
                if not abi_impl.startswith(SHORT_IMPLEMENTATION[target.implementation]):
                    reasons.append(f"abi {abi_tag} 与实现 {target.implementation} 不符")
                    continue
                if target.gil_disabled is None and abi_impl.endswith("t"):
                    reasons.append(
                        f"gil_disabled 未登记，无法判定 free-threaded abi {abi_tag}"
                    )
                    continue
                if (
                    target.gil_disabled is not None
                    and abi_impl.endswith("t") is not target.gil_disabled
                ):
                    reasons.append(
                        f"abi {abi_tag} 与 gil_disabled={target.gil_disabled} 冲突"
                    )
                    continue
            python_abi_ok = True

    if not python_abi_ok:
        return {
            "ok": False,
            "reason": "; ".join(reasons) or "没有任何 python/abi 组合兼容",
            **detail,
        }

    if target.platform is None:
        if all(tag == "any" for tag in platform_tags):
            return {
                "ok": True,
                "reason": "平台维度未登记：仅平台无关 any 标签可继续降级评估",
                **detail,
            }
        return {
            "ok": False,
            "reason": "platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐）",
            **detail,
        }

    target_platform = Platform.parse(target.platform)
    allowed_platform_tags = [*target_platform.compatible_tags, "any"]
    matched = [tag for tag in platform_tags if tag in allowed_platform_tags]
    if not matched:
        return {
            "ok": False,
            "reason": f"平台标签 {platform_tags} 不在目标兼容标签集合内",
            **detail,
        }
    return {
        "ok": True,
        "reason": f"平台标签命中 {matched}",
        "matched_platform_tags": matched,
        **detail,
    }


def classify_artifact(
    target: TargetRecord,
    host: VirtualHost,
    artifact: dict[str, Any],
    target_issues: list[dict[str, str]],
) -> dict[str, Any]:
    filename = artifact["filename"]
    marker_expression = artifact.get("marker")

    library_rank = target.env_spec().wheel_compatibility(filename)
    tag_gate = closed_tag_gate(target, filename)
    marker_verdict = guarded_marker_verdict(marker_expression, target)
    host_marker = host_raw_marker_verdict(marker_expression, host)

    platform_tags = tag_gate["platform_tags"]
    tag_families = sorted({platform_family(tag) for tag in platform_tags})
    target_sys_platform = declared_marker_environment(target).get("sys_platform")

    # --- three-way mutual verification -------------------------------------
    cross_checks: list[dict[str, Any]] = []
    if target.platform is not None and not any(
        issue["field"] in ("requires_python", "platform")
        and issue["severity"] == "hard"
        for issue in target_issues
    ):
        library_says_compatible = library_rank is not None
        gate_says_ok = tag_gate["ok"]
        if library_says_compatible == gate_says_ok:
            tag_cross = "agree"
        else:
            tag_cross = "mismatch"
        cross_checks.append(
            {
                "check": "library_wheel_compatibility_vs_closed_tag_gate",
                "library_rank": list(library_rank)
                if library_rank is not None
                else None,
                "gate_ok": tag_gate["ok"],
                "result": tag_cross,
            }
        )
    elif target.platform is None and library_rank is not None and library_rank[3] == -1:
        cross_checks.append(
            {
                "check": "missing_platform_sentinel_rank",
                "library_rank": list(library_rank),
                "result": "sentinel-platform-rank-minus-one；准入层按缺字段策略处理，"
                "不把 -1 当合法平台排名",
            }
        )

    family_consistent = None
    if target_sys_platform and tag_families and tag_families != ["any"]:
        family_consistent = all(
            family == target_sys_platform for family in tag_families
        )
        cross_checks.append(
            {
                "check": "wheel_platform_family_vs_target_sys_platform",
                "wheel_platform_families": tag_families,
                "target_sys_platform": target_sys_platform,
                "result": "agree" if family_consistent else "contradiction",
            }
        )

    cross_checks.append(
        {
            "check": "marker_environment_provenance",
            "environment_keys": sorted(marker_verdict["environment_used"].keys()),
            "result": "built-from-target-registry-only",
        }
    )

    # --- decision -----------------------------------------------------------
    hard_issues = [issue for issue in target_issues if issue["severity"] == "hard"]
    blockers: list[str] = []
    if hard_issues:
        decision = DECISION_BLOCKED
        blockers.extend(
            f"target-hard-missing:{issue['field']}" for issue in hard_issues
        )
    elif not tag_gate["ok"]:
        decision = DECISION_REJECT
        blockers.append(f"tag-gate:{tag_gate['reason']}")
    elif marker_verdict["status"] == "FAIL":
        decision = DECISION_REJECT
        blockers.append("marker-evaluates-false-under-target-env")
    elif marker_verdict["status"] == "UNKNOWN":
        decision = DECISION_PENDING
        unresolved = (
            marker_verdict["unregistered_variables"]
            + marker_verdict["missing_variables"]
        )
        blockers.append("marker-unresolved:" + ",".join(sorted(set(unresolved))))
    elif target.platform is None:
        decision = DECISION_DEGRADED
        blockers.append("target-field-missing:platform（仅平台无关工件降级放行）")
    else:
        decision = DECISION_ALLOW

    evidence_complete = decision in ADMITTED_DECISIONS and (
        library_rank is not None
        or (target.platform is None and decision == DECISION_DEGRADED)
    )
    cross_checks.append(
        {
            "check": "selected_artifact_evidence_complete",
            "decision": decision,
            "result": "complete" if evidence_complete else "n/a-or-blocked",
        }
    )

    return {
        "id": artifact["id"],
        "package": artifact["package"],
        "version": artifact["version"],
        "filename": filename,
        "license": artifact["license"],
        "marker_expression": marker_expression,
        "library_rank": list(library_rank) if library_rank is not None else None,
        "tag_gate_ok": tag_gate["ok"],
        "tag_gate_reason": tag_gate["reason"],
        "parsed_tags": detail_tags(tag_gate),
        "wheel_platform_families": tag_families,
        "marker_guarded_status": marker_verdict["status"],
        "marker_guarded_value": marker_verdict["value"],
        "marker_unregistered_variables": marker_verdict["unregistered_variables"],
        "marker_missing_variables": marker_verdict["missing_variables"],
        "marker_raw_under_host": host_marker,
        "cross_checks": cross_checks,
        "decision": decision,
        "blockers": blockers,
        "evidence_complete": evidence_complete,
    }


def detail_tags(tag_gate: dict[str, Any]) -> dict[str, list[str]]:
    return {
        "python_tags": tag_gate.get("python_tags", []),
        "abi_tags": tag_gate.get("abi_tags", []),
        "platform_tags": tag_gate.get("platform_tags", []),
    }


# ---------------------------------------------------------------------------
# Replay orchestration and reports.
# ---------------------------------------------------------------------------


def load_catalog() -> dict[str, Any]:
    with CATALOG_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)


def admitted_filenames(
    rows: list[dict[str, Any]], *, include_degraded: bool = False
) -> set[str]:
    decisions = {DECISION_ALLOW}
    if include_degraded:
        decisions.add(DECISION_DEGRADED)
    return {row["filename"] for row in rows if row["decision"] in decisions}


def build_license_manifest(
    report_cells: list[dict[str, Any]], catalog: dict[str, Any]
) -> dict[str, Any]:
    register = [
        {
            "id": artifact["id"],
            "package": artifact["package"],
            "version": artifact["version"],
            "filename": artifact["filename"],
            "spdx": artifact["license"]["spdx"],
            "license_name": artifact["license"]["name"],
            "license_file": artifact["license"]["license_file"],
            "marker": artifact.get("marker"),
        }
        for artifact in catalog["artifacts"]
    ]
    cells: list[dict[str, Any]] = []
    for cell in report_cells:
        admitted = [
            row for row in cell["rows"] if row["decision"] in ADMITTED_DECISIONS
        ]
        manifest_entries = [
            {
                "filename": row["filename"],
                "package": row["package"],
                "version": row["version"],
                "admission_class": row["decision"],
                "library_rank": row["library_rank"],
                "marker_verdict": row["marker_guarded_status"],
                "spdx": row["license"]["spdx"],
                "license_name": row["license"]["name"],
                "license_file": row["license"]["license_file"],
            }
            for row in sorted(admitted, key=lambda r: r["filename"])
        ]
        summary: dict[str, int] = {}
        for entry in manifest_entries:
            summary[entry["spdx"]] = summary.get(entry["spdx"], 0) + 1
        cells.append(
            {
                "cell_id": f"{cell['target']['target_id']}@{cell['host']['host_id']}",
                "target_id": cell["target"]["target_id"],
                "host_id": cell["host"]["host_id"],
                "admission_allowlist": sorted(
                    r["filename"]
                    for r in cell["rows"]
                    if r["decision"] == DECISION_ALLOW
                ),
                "degraded_allowlist": sorted(
                    r["filename"]
                    for r in cell["rows"]
                    if r["decision"] == DECISION_DEGRADED
                ),
                "license_manifest": manifest_entries,
                "license_summary_by_spdx": summary,
            }
        )
    return {
        "manifest_id": "target-admission-license-manifest-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "meaning": (
            "admission_allowlist/degraded_allowlist 是审批许可清单（谁获准部署）；"
            "license_manifest 是获选工件的开源许可清单（SPDX + 许可文件位置）；"
            "catalog_license_register 是全部候选的许可登记，含未获选项。"
        ),
        "cells": cells,
        "catalog_license_register": register,
    }


def host_fill_counterexample(catalog: dict[str, Any]) -> dict[str, Any]:
    """Anti-pattern replay: fill the missing platform from each virtual host."""
    result: dict[str, Any] = {}
    for host in VIRTUAL_HOSTS:
        filled = EnvSpec.from_spec(
            "==3.11.9",
            str(host.platform),
            host.implementation,
            host.gil_disabled,
        )
        result[host.host_id] = {
            "host_label": host.label,
            "filled_target": filled.as_dict(),
            "tag_compatible_filenames": sorted(
                artifact["filename"]
                for artifact in catalog["artifacts"]
                if filled.wheel_compatibility(artifact["filename"]) is not None
            ),
        }
    sets = {
        hid: set(entry["tag_compatible_filenames"]) for hid, entry in result.items()
    }
    result["diverges"] = sets[HOST_H1.host_id] != sets[HOST_H2.host_id]
    result["interpretation"] = (
        "同一缺 platform 目标若用宿主值补齐，H1 与 H2 选出的平台相关工件集合不同；"
        "这证明宿主值不能替待部署目标作决定。"
    )
    return result


def build_report() -> tuple[dict[str, Any], list[str]]:
    catalog = load_catalog()
    contract_failures: list[str] = []

    self_check = process_self_check()
    platform_contract = platform_string_contract_probe()

    cells: list[dict[str, Any]] = []
    invariance: list[dict[str, Any]] = []
    for target in TARGETS:
        issues = validate_target(target)
        per_host_rows: dict[str, list[dict[str, Any]]] = {}
        for host in VIRTUAL_HOSTS:
            rows = [
                classify_artifact(target, host, artifact, issues)
                for artifact in catalog["artifacts"]
            ]
            per_host_rows[host.host_id] = rows
            cells.append(
                {
                    "cell_id": f"{target.target_id}@{host.host_id}",
                    "target": target.to_dict(),
                    "target_registry_issues": issues,
                    "declared_marker_environment": declared_marker_environment(target),
                    "host": host.to_dict(),
                    "rows": rows,
                }
            )

        allow_sets = {
            hid: admitted_filenames(rows) for hid, rows in per_host_rows.items()
        }
        admit_with_degraded = {
            hid: admitted_filenames(rows, include_degraded=True)
            for hid, rows in per_host_rows.items()
        }
        invariant_allow = len({frozenset(v) for v in allow_sets.values()}) == 1
        invariant_all_admitted = (
            len({frozenset(v) for v in admit_with_degraded.values()}) == 1
        )
        invariance.append(
            {
                "target_id": target.target_id,
                "allow_sets_by_host": {k: sorted(v) for k, v in allow_sets.items()},
                "admitted_incl_degraded_by_host": {
                    k: sorted(v) for k, v in admit_with_degraded.items()
                },
                "allow_set_host_invariant": invariant_allow,
                "admitted_set_host_invariant": invariant_all_admitted,
            }
        )
        if not invariant_allow:
            contract_failures.append(
                f"{target.target_id}: ALLOW 集合在两个宿主间不一致: {allow_sets}"
            )
        if not invariant_all_admitted:
            contract_failures.append(
                f"{target.target_id}: 含降级放行的许可集合在两个宿主间不一致"
            )

    full_cell_rows = {
        host.host_id: next(
            cell["rows"]
            for cell in cells
            if cell["target"]["target_id"] == TARGET_FULL.target_id
            and cell["host"]["host_id"] == host.host_id
        )
        for host in VIRTUAL_HOSTS
    }
    missing_cell_rows = {
        host.host_id: next(
            cell["rows"]
            for cell in cells
            if cell["target"]["target_id"] == TARGET_MISSING_PLATFORM.target_id
            and cell["host"]["host_id"] == host.host_id
        )
        for host in VIRTUAL_HOSTS
    }

    full_allow_h1 = admitted_filenames(full_cell_rows[HOST_H1.host_id])
    if full_allow_h1 != EXPECTED_FULL_ALLOW:
        contract_failures.append(
            "FULL 目标实际候选与契约期望不符: "
            f"extra={sorted(full_allow_h1 - EXPECTED_FULL_ALLOW)} "
            f"missing={sorted(EXPECTED_FULL_ALLOW - full_allow_h1)}"
        )
    missing_admitted_h1 = admitted_filenames(
        missing_cell_rows[HOST_H1.host_id], include_degraded=True
    )
    if missing_admitted_h1 != EXPECTED_MISSING_PLATFORM_ADMITTED:
        contract_failures.append(
            "MISSING-PLATFORM 目标实际许可清单与契约期望不符: "
            f"got={sorted(missing_admitted_h1)}"
        )

    # Raw (host-default) marker verdicts must actually diverge in the degraded
    # scenario: this is the observable leak the guarded path removes.
    raw_pairs = {
        filename: {
            host.host_id: next(
                row["marker_raw_under_host"]
                for row in missing_cell_rows[host.host_id]
                if row["filename"] == filename
            )
            for host in VIRTUAL_HOSTS
        }
        for filename in EXPECTED_MISSING_PLATFORM_ADMITTED
        | {
            row["filename"]
            for row in missing_cell_rows[HOST_H1.host_id]
            if row["marker_expression"]
        }
    }
    raw_diverges = any(
        verdicts[HOST_H1.host_id] != verdicts[HOST_H2.host_id]
        for verdicts in raw_pairs.values()
    )
    if not raw_diverges:
        contract_failures.append(
            "预期缺字段场景下原始宿主 marker 求值应在 H1/H2 间出现分歧"
        )

    counterexample = host_fill_counterexample(catalog)
    if not counterexample["diverges"]:
        contract_failures.append("宿主补齐反例未产生分歧候选集")

    cross_mismatches = []
    for cell in cells:
        for row in cell["rows"]:
            for check in row["cross_checks"]:
                if check.get("result") == "mismatch":
                    cross_mismatches.append(
                        {
                            "cell": cell["cell_id"],
                            "filename": row["filename"],
                            "check": check,
                        }
                    )
    if cross_mismatches:
        contract_failures.append(f"标签/门控交叉校验不一致: {cross_mismatches}")

    license_manifest = build_license_manifest(cells, catalog)

    report = {
        "report_id": "target-admission-replay-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "question_id": "FB-20261205-WORK-58436",
        "toolchain": {
            "python": sys.version.split()[0],
            "python_executable": sys.executable,
            "dep_logic_path": str(
                Path(__import__("dep_logic").__file__).resolve()
                if hasattr(__import__("dep_logic"), "__file__")
                else SRC_DIR / "dep_logic"
            ),
        },
        "principles": [
            "目标登记是选件与审批的唯一权威输入",
            "宿主探测只用于进程自检与问题诊断，不补齐缺失目标字段",
            "标签、PEP 508 Marker、选出的工件三方互验",
            "必要字段缺失时显式 PENDING/DEGRADED_ALLOW/REJECT/BLOCKED，绝不静默放行",
            "完整目标在两个虚拟宿主上必须得到相同候选与许可清单",
        ],
        "stage_1_process_self_check": self_check,
        "platform_string_contract": platform_contract,
        "matrix": {
            "hosts": [host.to_dict() for host in VIRTUAL_HOSTS],
            "targets": [target.to_dict() for target in TARGETS],
            "cells": cells,
        },
        "host_invariance": invariance,
        "host_raw_marker_divergence_evidence": raw_pairs,
        "host_fill_counterexample": counterexample,
        "license_manifest": license_manifest,
        "contract_checks": {
            "failures": contract_failures,
            "passed": not contract_failures,
        },
    }
    return report, contract_failures


# ---------------------------------------------------------------------------
# Markdown rendering (human-readable approval attachment).
# ---------------------------------------------------------------------------


def _fmt_rank(rank: list[int] | None) -> str:
    return "—" if rank is None else "(" + ", ".join(str(part) for part in rank) + ")"


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# 目标环境准入重放报告（dep-logic）")
    lines.append("")
    lines.append(f"- 报告生成时间（UTC）：`{report['generated_at']}`")
    lines.append(f"- 任务：`{report['question_id']}`")
    lines.append(
        f"- 运行 Python：`{report['toolchain']['python']}`"
        f"（`{report['toolchain']['python_executable']}`）"
    )
    lines.append(
        f"- 契约自检：**{'全部通过' if report['contract_checks']['passed'] else '存在失败'}**"
    )
    lines.append("")
    lines.append("## 1. 进程自检（真实调试宿主，仅诊断）")
    sc = report["stage_1_process_self_check"]
    lines.append("")
    lines.append(f"- 实测 `EnvSpec.current()`：`{sc['env_spec_string']}`")
    lines.append(f"- `as_dict()`：`{json.dumps(sc['env_spec'], ensure_ascii=False)}`")
    lines.append(
        f"- `EnvSpec.markers()` 实际返回：`{json.dumps(sc['env_spec_markers'], ensure_ascii=False)}`"
    )
    lines.append(
        "- 该结果来自运行本脚本的真实机器；它只回答“重放跑在哪”，不参与目标审批。"
    )
    lines.append("")
    lines.append("## 2. 平台字符串登记契约")
    lines.append("")
    lines.append(
        "| 登记表字符串 | 解析结果 | sys_platform | platform_system | machine |"
    )
    lines.append("| --- | --- | --- | --- | --- |")
    for probe in report["platform_string_contract"]:
        if "raises" in probe:
            parsed = f"❌ {probe['raises']}"
            sys_plat = system = machine = "—"
        else:
            parsed = (
                f"`{probe['parsed_canonical']}` ({probe['os_class']}/{probe['arch']})"
            )
            sys_plat = probe["marker_sys_platform"]
            system = probe["marker_platform_system"]
            machine = probe["marker_platform_machine"]
        lines.append(
            f"| `{probe['registered_string']}` | {parsed} | `{sys_plat}` | `{system}` | `{machine}` |"
        )
    lines.append("")
    lines.append("## 3. 四格重放结果（2 虚拟宿主 × 2 目标）")
    lines.append("")
    for cell in report["matrix"]["cells"]:
        target = cell["target"]
        host = cell["host"]
        lines.append(f"### {cell['cell_id']}")
        lines.append("")
        lines.append(f"- 目标：`{target['target_id']}` — {target['label']}")
        lines.append(
            f"- 宿主（仅执行/诊断上下文）：`{host['host_id']}` {host['label']}"
        )
        lines.append(
            f"- 封闭 marker 环境（仅来自目标登记）："
            f"`{json.dumps(cell['declared_marker_environment'], ensure_ascii=False)}`"
        )
        if cell["target_registry_issues"]:
            for issue in cell["target_registry_issues"]:
                lines.append(
                    f"- ⚠️ 登记问题 `{issue['field']}`（{issue['severity']}）：{issue['action']}"
                )
        lines.append("")
        lines.append(
            "| 候选工件 | 库标签 rank | 标签门 | 守卫 Marker | 宿主原始 Marker | 决策 | 阻塞/依据 |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for row in cell["rows"]:
            reason = "; ".join(row["blockers"]) or row["tag_gate_reason"]
            reason = reason.replace("|", "\\|")
            lines.append(
                f"| `{row['filename']}` | `{_fmt_rank(row['library_rank'])}` | "
                f"{'ok' if row['tag_gate_ok'] else 'FAIL'} | {row['marker_guarded_status']} | "
                f"{row['marker_raw_under_host']} | **{row['decision']}** | {reason} |"
            )
        allow = [r["filename"] for r in cell["rows"] if r["decision"] == DECISION_ALLOW]
        degraded = [
            r["filename"] for r in cell["rows"] if r["decision"] == DECISION_DEGRADED
        ]
        lines.append("")
        lines.append(f"- 审批许可清单（ALLOW，{len(allow)}）：")
        for name in allow:
            lines.append(f"  - `{name}`")
        if degraded:
            lines.append(
                f"- 降级许可清单（DEGRADED_ALLOW，{len(degraded)}，缺 platform 条件）："
            )
            for name in degraded:
                lines.append(f"  - `{name}`")
        lines.append("")
    lines.append("## 4. 宿主无关性契约")
    lines.append("")
    lines.append("| 目标 | ALLOW 集合 H1==H2 | 含降级集合 H1==H2 |")
    lines.append("| --- | --- | --- |")
    for item in report["host_invariance"]:
        lines.append(
            f"| `{item['target_id']}` | {'✅' if item['allow_set_host_invariant'] else '❌'} | "
            f"{'✅' if item['admitted_set_host_invariant'] else '❌'} |"
        )
    lines.append("")
    lines.append("## 5. 宿主补齐反例（禁止路径）")
    cc = report["host_fill_counterexample"]
    for host_id in ("H1", "H2"):
        entry = cc[host_id]
        lines.append(
            f"- {entry['host_label']} 用自身值补齐缺 platform 目标后，库标签兼容集合（{len(entry['tag_compatible_filenames'])}）："
        )
        for name in entry["tag_compatible_filenames"]:
            lines.append(f"  - `{name}`")
    lines.append(
        f"- 两宿主集合是否分歧：**{'是' if cc['diverges'] else '否'}** — {cc['interpretation']}"
    )
    lines.append("")
    lines.append("## 6. 许可清单（获选工件）")
    lines.append("")
    for cell_manifest in report["license_manifest"]["cells"]:
        lines.append(f"### {cell_manifest['cell_id']}")
        lines.append("")
        lines.append("| 工件 | 准入类别 | rank | Marker | SPDX | 许可文件 |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for entry in cell_manifest["license_manifest"]:
            lines.append(
                f"| `{entry['filename']}` | {entry['admission_class']} | "
                f"`{_fmt_rank(entry['library_rank'])}` | {entry['marker_verdict']} | "
                f"{entry['spdx']} | `{entry['license_file']}` |"
            )
        summary = ", ".join(
            f"{spdx}×{count}"
            for spdx, count in sorted(cell_manifest["license_summary_by_spdx"].items())
        )
        lines.append("")
        lines.append(f"- 许可汇总：{summary or '无获选工件'}")
        lines.append("")
    lines.append("## 7. 契约检查")
    lines.append("")
    if report["contract_checks"]["passed"]:
        lines.append("- ✅ 四格重放完成；完整目标两宿主候选集合一致且等于契约期望。")
        lines.append(
            "- ✅ 缺 platform 目标两宿主许可集合一致（仅 2 个纯 any 工件降级放行）。"
        )
        lines.append("- ✅ 标签库结果与封闭标签门在完整目标上全部一致。")
        lines.append(
            "- ✅ 宿主补齐反例在 H1/H2 上产生分歧集合；原始宿主 marker 求值存在分歧证据。"
        )
    else:
        for failure in report["contract_checks"]["failures"]:
            lines.append(f"- ❌ {failure}")
    lines.append("")
    return "\n".join(lines)


def write_outputs(report: dict[str, Any]) -> tuple[Path, Path, Path]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    json_path = OUT_DIR / "replay-report.json"
    license_path = OUT_DIR / "license-manifest.json"
    md_path = OUT_DIR / "replay-report.md"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    license_path.write_text(
        json.dumps(report["license_manifest"], ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, license_path, md_path


def main() -> int:
    report, failures = build_report()
    json_path, license_path, md_path = write_outputs(report)

    print(f"[admission] report written: {json_path.relative_to(REPO_ROOT)}")
    print(f"[admission] license manifest: {license_path.relative_to(REPO_ROOT)}")
    print(f"[admission] markdown report: {md_path.relative_to(REPO_ROOT)}")
    for item in report["host_invariance"]:
        print(
            f"[admission] {item['target_id']}: "
            f"allow_invariant={item['allow_set_host_invariant']} "
            f"admitted_invariant={item['admitted_set_host_invariant']}"
        )
    cc = report["host_fill_counterexample"]
    print(f"[admission] host-fill counterexample diverges={cc['diverges']}")
    if failures:
        print("[admission] CONTRACT FAILURES:")
        for failure in failures:
            print(" -", failure)
        return 1
    print(
        "[admission] OK: target decisions are host-invariant; host values are diagnostics only."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
