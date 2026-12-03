from __future__ import annotations

__lazy_modules__ = {
    "cibuildwheel.environment",
    "cibuildwheel.options",
    "cibuildwheel.platforms",
    "cibuildwheel.selector",
    "cibuildwheel.util.resources",
    "collections",
    "contextlib",
    "dataclasses",
    "functools",
    "json",
    "os",
    "pathlib",
    "re",
}

import contextlib
import dataclasses
import functools
import json
import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cibuildwheel.environment import EnvironmentParseError, parse_environment
from cibuildwheel.options import (
    CommandLineArguments,
    EnvironmentFormat,
    InheritRule,
    ListFormat,
    Options,
    OptionsReader,
    TracedOption,
    TraceLayer,
    compute_options,
)
from cibuildwheel.platforms import ALL_PLATFORM_MODULES, get_build_identifiers
from cibuildwheel.selector import selector_matches
from cibuildwheel.util import resources

TYPE_CHECKING = False
if TYPE_CHECKING:
    from cibuildwheel.typing import PlatformName

_PLAN_NULL_CONTEXT = contextlib.nullcontext()

PLAN_SCHEMA_VERSION = 1
PLAN_KIND = "cibuildwheel-review-plan"

# Phase ordering inside one target's build loop, mirroring the platform
# modules (before_build -> wheel build -> repair -> audit -> before_test -> test).
TARGET_PHASE_ORDER: tuple[str, ...] = (
    "before_build",
    "build_wheel",
    "repair",
    "audit",
    "before_test",
    "test",
)

_SHELL_HOOK_SPECS: tuple[tuple[str, str, str], ...] = (
    # (phase, option name, BuildOptions attribute)
    ("before_build", "before-build", "before_build"),
    ("repair", "repair-wheel-command", "repair_command"),
    ("before_test", "before-test", "before_test"),
    ("test", "test-command", "test_command"),
)


@dataclasses.dataclass(frozen=True)
class SourceRef:
    """A reviewable pointer to the configuration layer that supplied a value."""

    kind: str
    label: str
    path: str | None = None
    line: int | None = None
    env_var: str | None = None
    option: str | None = None
    override_index: int | None = None
    override_select: str | None = None

    def to_dict(self) -> dict[str, str | int | None]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class LayerTrace:
    """One cascade layer considered while resolving an option."""

    source: SourceRef
    raw_value: Any
    inherit: str
    decisive: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source.to_dict(),
            "raw_value": self.raw_value,
            "inherit": self.inherit,
            "decisive": self.decisive,
        }


@dataclasses.dataclass(frozen=True)
class OptionTrace:
    """Resolved option value plus the full source chain."""

    name: str
    resolved: str
    effective_source: SourceRef
    layers: tuple[LayerTrace, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "resolved": self.resolved,
            "effective_source": self.effective_source.to_dict(),
            "layers": [layer.to_dict() for layer in self.layers],
        }


@dataclasses.dataclass(frozen=True)
class PlanStep:
    """One approved command/action in the review plan."""

    step_id: str
    phase: str
    scope: str  # "platform" (shared once per platform group) or "target"
    platform: str
    group: str
    command: str
    runner: str  # "shell" or "argv"
    source: SourceRef
    trace: tuple[LayerTrace, ...]
    target: str | None = None
    anchor_target: str | None = None
    argv: tuple[str, ...] | None = None
    shared: bool = False
    configurable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "phase": self.phase,
            "scope": self.scope,
            "platform": self.platform,
            "group": self.group,
            "target": self.target,
            "anchor_target": self.anchor_target,
            "shared": self.shared,
            "configurable": self.configurable,
            "runner": self.runner,
            "command": self.command,
            "argv": list(self.argv) if self.argv is not None else None,
            "source": self.source.to_dict(),
            "trace": [layer.to_dict() for layer in self.trace],
        }


@dataclasses.dataclass(frozen=True)
class EnvVarRecord:
    name: str
    value: str
    source: SourceRef

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "value": self.value, "source": self.source.to_dict()}


@dataclasses.dataclass(frozen=True)
class TargetPlan:
    identifier: str
    platform: str
    arch: str | None
    order: int
    matched_override_indices: tuple[int, ...]
    environment_variables: dict[str, str]
    environment_sources: tuple[EnvVarRecord, ...]
    steps: tuple[PlanStep, ...]
    build_frontend: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "platform": self.platform,
            "arch": self.arch,
            "order": self.order,
            "matched_override_indices": list(self.matched_override_indices),
            "build_frontend": self.build_frontend,
            "environment_variables": dict(sorted(self.environment_variables.items())),
            "environment": [record.to_dict() for record in self.environment_sources],
            "steps": [step.to_dict() for step in self.steps],
        }


@dataclasses.dataclass(frozen=True)
class OverrideRecord:
    index: int
    select: str
    source: SourceRef
    options: dict[str, Any]
    inherit: dict[str, str]
    matched_identifiers: tuple[str, ...]
    matched_candidates: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class ExclusionReason:
    code: str
    detail: str
    source: SourceRef | None
    pattern: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "detail": self.detail,
            "pattern": self.pattern,
            "source": self.source.to_dict() if self.source is not None else None,
        }


@dataclasses.dataclass(frozen=True)
class ExcludedTarget:
    identifier: str
    arch: str | None
    order: int
    reasons: tuple[ExclusionReason, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "arch": self.arch,
            "order": self.order,
            "excluded": True,
            "reasons": [reason.to_dict() for reason in self.reasons],
        }


@dataclasses.dataclass(frozen=True)
class SelectionInfo:
    build: OptionTrace
    skip: OptionTrace
    test_skip: OptionTrace
    archs: OptionTrace
    enable: OptionTrace
    requires_python: SourceRef | None
    cli_enable: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "build": self.build.to_dict(),
            "skip": self.skip.to_dict(),
            "test_skip": self.test_skip.to_dict(),
            "archs": self.archs.to_dict(),
            "enable": self.enable.to_dict(),
            "requires_python": self.requires_python.to_dict()
            if self.requires_python is not None
            else None,
            "cli_enable": list(self.cli_enable),
        }


@dataclasses.dataclass(frozen=True)
class BuildPlan:
    platform: str
    config_file: str | None
    selection: SelectionInfo
    overrides: tuple[OverrideRecord, ...]
    platform_steps: tuple[PlanStep, ...]
    targets: tuple[TargetPlan, ...]
    excluded: tuple[ExcludedTarget, ...]
    notes: tuple[str, ...] = ()
    schema_version: int = PLAN_SCHEMA_VERSION
    kind: str = PLAN_KIND

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kind": self.kind,
            "platform": self.platform,
            "config_file": self.config_file,
            "selection": self.selection.to_dict(),
            "overrides": [override.to_dict() for override in self.overrides],
            "platform_steps": [step.to_dict() for step in self.platform_steps],
            "targets": [target.to_dict() for target in self.targets],
            "excluded": [target.to_dict() for target in self.excluded],
            "notes": list(self.notes),
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def write_json(self, path: str | Path) -> None:
        Path(path).write_text(self.to_json() + "\n", encoding="utf-8")

    def iter_execution_steps(self) -> Sequence[PlanStep]:
        """
        Yield steps in the order the real platform build executes them:
        platform-group preparation (``before_all``, once per group) first,
        then each selected target's hook pipeline in identifier order.
        """
        steps: list[PlanStep] = list(self.platform_steps)
        for target in self.targets:
            steps.extend(target.steps)
        return steps

    def target_by_identifier(self, identifier: str) -> TargetPlan:
        for target in self.targets:
            if target.identifier == identifier:
                return target
        msg = f"Unknown selected target: {identifier}"
        raise KeyError(msg)


def build_review_plan(
    *,
    package_dir: str | Path = ".",
    platform: PlatformName = "macos",
    env: Mapping[str, str] | None = None,
    config_file: str | Path | None = None,
) -> BuildPlan:
    """
    Build a review plan from a project using cibuildwheel's real option
    resolution and target selection.

    This never runs a build: it drives :class:`cibuildwheel.options.Options`
    and the platform module's configuration enumeration, then annotates every
    resolved step with its configuration source chain.
    """
    arguments = CommandLineArguments.defaults()
    arguments.package_dir = Path(package_dir).resolve()
    if config_file is not None:
        arguments.config_file = str(config_file)

    resolved_env: dict[str, str] = dict(env) if env is not None else dict(os.environ)

    options = compute_options(platform=platform, command_line_arguments=arguments, env=resolved_env)
    return plan_from_options(options)


def plan_from_options(
    options: Options, *, selected_identifiers: Sequence[str] | None = None
) -> BuildPlan:
    """Build a :class:`BuildPlan` from an already-constructed :class:`Options`."""
    platform = options.platform
    platform_module = ALL_PLATFORM_MODULES[platform]
    reader = options.reader
    config_path = options.config_file_path
    config_text = (
        config_path.read_text(encoding="utf-8")
        if config_path is not None and config_path.exists()
        else None
    )

    all_configs = list(platform_module.all_python_configurations())
    all_identifiers = [config.identifier for config in all_configs]

    if selected_identifiers is None:
        selected_identifiers = get_build_identifiers(
            platform_module=platform_module,
            build_selector=options.globals.build_selector,
            architectures=options.globals.architectures,
        )

    selection = _build_selection_info(options, config_path, config_text)
    override_records = _build_override_records(
        reader=reader,
        config_path=config_path,
        config_text=config_text,
        selected_identifiers=selected_identifiers,
        all_identifiers=all_identifiers,
    )

    excluded = _build_excluded_targets(
        all_configs=all_configs,
        options=options,
        selection=selection,
    )

    platform_steps: list[PlanStep] = []
    notes: list[str] = []
    if selected_identifiers:
        anchor_identifier = selected_identifiers[0]
        anchor_options = options.build_options(anchor_identifier)
        before_all_trace = _trace_option(
            reader,
            identifier=anchor_identifier,
            name="before-all",
            option_format=ListFormat(sep=" && "),
        )
        if before_all_trace.resolved != anchor_options.before_all:
            msg = (
                f"Plan trace for {anchor_identifier} before-all disagrees with "
                f"BuildOptions: {before_all_trace.resolved!r} != {anchor_options.before_all!r}"
            )
            raise RuntimeError(msg)
        if before_all_trace.resolved.strip():
            platform_steps.append(
                _make_step(
                    step_id="platform:before_all",
                    phase="before_all",
                    scope="platform",
                    platform=platform,
                    group=platform,
                    command=before_all_trace.resolved,
                    runner="shell",
                    trace=before_all_trace,
                    source=before_all_trace.effective_source,
                    anchor_target=anchor_identifier,
                    shared=True,
                )
            )

        before_all_values = {
            options.build_options(identifier).before_all for identifier in selected_identifiers
        }
        if len(before_all_values) > 1:
            notes.append(
                "before-all resolves to different values per target; on macOS/Windows "
                "cibuildwheel runs it once using the first selected identifier and "
                "rejects conflicting values via check_for_invalid_configuration()."
            )

    targets: list[TargetPlan] = []
    for order, identifier in enumerate(selected_identifiers):
        targets.append(
            _build_target_plan(
                order=order,
                identifier=identifier,
                platform=platform,
                options=options,
            )
        )

    return BuildPlan(
        platform=platform,
        config_file=str(config_path) if config_path is not None else None,
        selection=selection,
        overrides=tuple(override_records),
        platform_steps=tuple(platform_steps),
        targets=tuple(targets),
        excluded=tuple(excluded),
        notes=tuple(notes),
    )


def _build_selection_info(
    options: Options, config_path: Path | None, config_text: str | None
) -> SelectionInfo:
    reader = options.reader

    build_trace = _trace_option(
        reader, identifier=None, name="build", env_plat=False, option_format=ListFormat(sep=" ")
    )
    skip_trace = _trace_option(
        reader, identifier=None, name="skip", env_plat=False, option_format=ListFormat(sep=" ")
    )
    test_skip_trace = _trace_option(
        reader, identifier=None, name="test-skip", env_plat=False, option_format=ListFormat(sep=" ")
    )
    archs_trace = _trace_option(
        reader, identifier=None, name="archs", option_format=ListFormat(sep=" "), ignore_empty=True
    )
    enable_trace = _trace_option(
        reader,
        identifier=None,
        name="enable",
        env_plat=False,
        option_format=ListFormat(sep=" "),
        default_env_rule=InheritRule.APPEND,
    )

    requires_python_source: SourceRef | None = None
    if options.env.get("CIBW_PROJECT_REQUIRES_PYTHON"):
        requires_python_source = SourceRef(
            kind="env",
            label="environment variable CIBW_PROJECT_REQUIRES_PYTHON",
            env_var="CIBW_PROJECT_REQUIRES_PYTHON",
            option="requires-python",
        )
    elif options.pyproject_toml is not None and "project" in options.pyproject_toml:
        line = _find_toml_line(config_text, "requires-python", section="project")
        requires_python_source = SourceRef(
            kind="config",
            label=f"{config_path} [project] requires-python"
            if config_path
            else "[project] requires-python",
            path=str(config_path) if config_path is not None else None,
            line=line,
            option="requires-python",
        )

    return SelectionInfo(
        build=build_trace,
        skip=skip_trace,
        test_skip=test_skip_trace,
        archs=archs_trace,
        enable=enable_trace,
        requires_python=requires_python_source,
        cli_enable=tuple(options.command_line_arguments.enable),
    )


def _build_override_records(
    *,
    reader: OptionsReader,
    config_path: Path | None,
    config_text: str | None,
    selected_identifiers: Sequence[str],
    all_identifiers: Sequence[str],
) -> list[OverrideRecord]:
    records: list[OverrideRecord] = []
    for index, override in enumerate(reader.overrides):
        line = _find_toml_line(config_text, "select", override_index=index)
        source = SourceRef(
            kind="override",
            label=(
                f"{config_path} [tool.cibuildwheel.overrides[{index}]] "
                f"select={override.select_pattern!r}"
                if config_path is not None
                else f"overrides[{index}] select={override.select_pattern!r}"
            ),
            path=str(config_path) if config_path is not None else None,
            line=line,
            option="overrides",
            override_index=index,
            override_select=override.select_pattern,
        )
        records.append(
            OverrideRecord(
                index=index,
                select=override.select_pattern,
                source=source,
                options=dict(override.options),
                inherit={name: rule.name.lower() for name, rule in override.inherit.items()},
                matched_identifiers=tuple(
                    identifier
                    for identifier in selected_identifiers
                    if selector_matches(override.select_pattern, identifier)
                ),
                matched_candidates=tuple(
                    identifier
                    for identifier in all_identifiers
                    if selector_matches(override.select_pattern, identifier)
                ),
            )
        )
    return records


def _build_excluded_targets(
    *,
    all_configs: Sequence[Any],
    options: Options,
    selection: SelectionInfo,
) -> list[ExcludedTarget]:
    selector = options.globals.build_selector
    architectures = options.globals.architectures
    arch_source = selection.archs.effective_source

    excluded: list[ExcludedTarget] = []
    for order, config in enumerate(all_configs):
        identifier: str = config.identifier
        arch = _arch_from_identifier(identifier, options.platform, config)

        if not _architecture_matches(options.platform, config, architectures):
            excluded.append(
                ExcludedTarget(
                    identifier=identifier,
                    arch=arch,
                    order=order,
                    reasons=(
                        ExclusionReason(
                            code="architecture",
                            detail=(
                                f"Architecture {arch!r} is not in the configured archs "
                                f"{selection.archs.resolved!r}"
                            ),
                            source=arch_source,
                            pattern=selection.archs.resolved,
                        ),
                    ),
                )
            )
            continue

        decision = selector.explain(identifier)
        if decision.included:
            continue

        source: SourceRef | None = None
        if decision.stage == "build_pattern":
            source = selection.build.effective_source
        elif decision.stage == "skip_pattern":
            source = selection.skip.effective_source
        elif decision.stage == "enable_group":
            source = selection.enable.effective_source
        elif decision.stage == "requires_python":
            source = selection.requires_python

        excluded.append(
            ExcludedTarget(
                identifier=identifier,
                arch=arch,
                order=order,
                reasons=(
                    ExclusionReason(
                        code=decision.stage,
                        detail=decision.reason,
                        source=source,
                        pattern=decision.pattern,
                    ),
                ),
            )
        )

    return excluded


def _build_target_plan(
    *,
    order: int,
    identifier: str,
    platform: PlatformName,
    options: Options,
) -> TargetPlan:
    build_options = options.build_options(identifier)
    reader = options.reader

    matched_overrides = tuple(
        index
        for index, override in enumerate(reader.overrides)
        if selector_matches(override.select_pattern, identifier)
    )

    steps: list[PlanStep] = []
    with reader.identifier(identifier):
        for phase, option_name, attribute in _SHELL_HOOK_SPECS:
            traced = _trace_option(
                reader,
                identifier=identifier,
                name=option_name,
                option_format=ListFormat(sep=" && "),
            )
            resolved_value = getattr(build_options, attribute)
            if traced.resolved != resolved_value:
                # The trace must agree with the cached BuildOptions that the
                # real platform loop consumes. A mismatch means the cascade
                # instrumentation drifted from the production resolution.
                msg = (
                    f"Plan trace for {identifier} {option_name!r} disagrees with "
                    f"BuildOptions: {traced.resolved!r} != {resolved_value!r}"
                )
                raise RuntimeError(msg)
            if not traced.resolved.strip():
                continue
            if phase == "test" and not options.globals.test_selector(identifier):
                continue
            steps.append(
                _make_step(
                    step_id=f"target:{identifier}:{phase}",
                    phase=phase,
                    scope="target",
                    platform=platform,
                    group=platform,
                    command=traced.resolved,
                    runner="shell",
                    trace=traced,
                    source=traced.effective_source,
                    target=identifier,
                )
            )

        audit_trace = _trace_option(
            reader,
            identifier=identifier,
            name="audit-command",
            option_format=ListFormat(sep=" && "),
        )
        audit_resolved = " && ".join(build_options.audit_command)
        if audit_trace.resolved != audit_resolved:
            msg = (
                f"Plan trace for {identifier} audit-command disagrees with BuildOptions: "
                f"{audit_trace.resolved!r} != {audit_resolved!r}"
            )
            raise RuntimeError(msg)
        if audit_trace.resolved.strip():
            steps.append(
                _make_step(
                    step_id=f"target:{identifier}:audit",
                    phase="audit",
                    scope="target",
                    platform=platform,
                    group=platform,
                    command=audit_trace.resolved,
                    runner="shell",
                    trace=audit_trace,
                    source=audit_trace.effective_source,
                    target=identifier,
                )
            )

        steps.append(_build_core_step(identifier=identifier, platform=platform, options=options))

        environment_trace = _trace_option(
            reader,
            identifier=identifier,
            name="environment",
            option_format=EnvironmentFormat(),
        )

    environment_values = build_options.environment.as_dictionary(prev_environment={})
    environment_sources = _attribute_environment(environment_values, environment_trace)

    return TargetPlan(
        identifier=identifier,
        platform=platform,
        arch=_arch_from_identifier(identifier, platform, None),
        order=order,
        matched_override_indices=matched_overrides,
        environment_variables=environment_values,
        environment_sources=tuple(environment_sources),
        steps=tuple(_order_target_steps(steps)),
        build_frontend=build_options.build_frontend.name,
    )


def _order_target_steps(steps: Sequence[PlanStep]) -> list[PlanStep]:
    by_phase = {step.phase: step for step in steps}
    ordered = [by_phase[phase] for phase in TARGET_PHASE_ORDER if phase in by_phase]
    extra = [step for step in steps if step.phase not in TARGET_PHASE_ORDER]
    ordered.extend(extra)
    return ordered


def _build_core_step(*, identifier: str, platform: PlatformName, options: Options) -> PlanStep:
    build_options = options.build_options(identifier)
    package_dir = options.globals.package_dir
    frontend = build_options.build_frontend.name
    out_dir = f"<tmp>/{identifier}/built_wheel"

    argv: tuple[str, ...]
    if frontend in {"build", "build[uv]"}:
        argv = ("python", "-m", "build", str(package_dir), "--wheel", f"--outdir={out_dir}")
        command = " ".join(argv)
    elif frontend == "pip":
        argv = (
            "python",
            "-m",
            "pip",
            "wheel",
            str(package_dir),
            f"--wheel-dir={out_dir}",
            "--no-deps",
        )
        command = " ".join(argv)
    elif frontend == "uv":
        argv = ("uv", "build", str(package_dir), "--wheel", f"--out-dir={out_dir}")
        command = " ".join(argv)
    else:
        argv = ("python", "-m", frontend, str(package_dir), "--wheel")
        command = " ".join(argv)

    source = SourceRef(
        kind="core",
        label=f"cibuildwheel {platform} build loop (cibuildwheel.platforms.{platform}.build)",
        option="build-frontend",
    )
    return PlanStep(
        step_id=f"target:{identifier}:build_wheel",
        phase="build_wheel",
        scope="target",
        platform=platform,
        group=platform,
        command=command,
        runner="argv",
        source=source,
        trace=(),
        target=identifier,
        argv=argv,
        shared=False,
        configurable=False,
    )


def _attribute_environment(
    resolved_values: Mapping[str, str], trace: OptionTrace
) -> list[EnvVarRecord]:
    defining_layers: dict[str, LayerTrace] = {}
    for layer_trace in trace.layers:
        for name in _environment_layer_names(layer_trace):
            defining_layers[name] = layer_trace

    def source_for(name: str) -> SourceRef:
        layer_trace = defining_layers.get(name)
        if layer_trace is not None:
            return layer_trace.source
        return SourceRef(
            kind="resolved",
            label="cibuildwheel environment resolution (ParsedEnvironment)",
            option="environment",
        )

    return [
        EnvVarRecord(name=name, value=value, source=source_for(name))
        for name, value in resolved_values.items()
    ]


def _environment_layer_names(layer_trace: LayerTrace) -> list[str]:
    raw = layer_trace.raw_value
    if isinstance(raw, Mapping):
        return [str(key) for key in raw]
    if isinstance(raw, str) and raw.strip():
        try:
            return [assignment.name for assignment in parse_environment(raw).assignments]
        except EnvironmentParseError:
            return re.findall(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)=", raw)
    return []


def _trace_option(
    reader: OptionsReader,
    *,
    identifier: str | None,
    name: str,
    option_format: Any = None,
    env_plat: bool = True,
    ignore_empty: bool = False,
    default_env_rule: InheritRule | None = None,
) -> OptionTrace:
    context = reader.identifier(identifier) if identifier is not None else _PLAN_NULL_CONTEXT
    with context:
        traced: TracedOption = reader.trace_get(
            name,
            env_plat=env_plat,
            option_format=option_format,
            ignore_empty=ignore_empty,
            **({"default_env_rule": default_env_rule} if default_env_rule is not None else {}),
        )
    config_path = reader.config_file_path
    config_text = (
        _read_config_text(config_path) if config_path is not None and config_path.exists() else None
    )
    platform = reader.platform
    layers = tuple(
        LayerTrace(
            source=_source_ref_for_layer(
                layer,
                name=name,
                config_path=config_path,
                config_text=config_text,
                platform=platform,
            ),
            raw_value=layer.value,
            inherit=layer.inherit.name.lower(),
            decisive=traced.effective_index == index,
        )
        for index, layer in enumerate(traced.layers)
    )
    effective_index = traced.effective_index if traced.effective_index is not None else 0
    effective_source = layers[effective_index].source
    return OptionTrace(
        name=name, resolved=traced.value, effective_source=effective_source, layers=layers
    )


@functools.cache
def _read_config_text(config_path: Path) -> str:
    return config_path.read_text(encoding="utf-8")


def _source_ref_for_layer(
    layer: TraceLayer,
    *,
    name: str,
    config_path: Path | None,
    config_text: str | None,
    platform: str,
) -> SourceRef:
    defaults_path = resources.DEFAULTS
    defaults_label = str(defaults_path)

    match layer.layer:
        case "default":
            return SourceRef(
                kind="default",
                label=f"cibuildwheel built-in defaults ({defaults_label}) [tool.cibuildwheel] {name}",
                path=defaults_label,
                option=name,
            )
        case "default-platform":
            return SourceRef(
                kind="default-platform",
                label=(
                    f"cibuildwheel platform defaults ({defaults_label}) "
                    f"[tool.cibuildwheel.{platform}] {name}"
                ),
                path=defaults_label,
                option=name,
            )
        case "config":
            line = _find_toml_line(config_text, name, section="tool.cibuildwheel")
            return SourceRef(
                kind="config",
                label=f"{config_path} [tool.cibuildwheel] {name}"
                if config_path
                else f"[tool.cibuildwheel] {name}",
                path=str(config_path) if config_path is not None else None,
                line=line,
                option=name,
            )
        case "config-platform":
            line = _find_toml_line(config_text, name, section=f"tool.cibuildwheel.{platform}")
            return SourceRef(
                kind="platform-config",
                label=(
                    f"{config_path} [tool.cibuildwheel.{platform}] {name}"
                    if config_path
                    else f"[tool.cibuildwheel.{platform}] {name}"
                ),
                path=str(config_path) if config_path is not None else None,
                line=line,
                option=name,
            )
        case "override":
            line = _find_toml_line(config_text, name, override_index=layer.override_index or 0)
            return SourceRef(
                kind="override",
                label=(
                    f"{config_path} [tool.cibuildwheel.overrides[{layer.override_index}]] "
                    f"select={layer.override_select!r} {name}"
                    if config_path is not None
                    else f"overrides[{layer.override_index}] select={layer.override_select!r} {name}"
                ),
                path=str(config_path) if config_path is not None else None,
                line=line,
                option=name,
                override_index=layer.override_index,
                override_select=layer.override_select,
            )
        case "env" | "env-platform":
            return SourceRef(
                kind="env",
                label=f"environment variable {layer.env_var} ({name})",
                env_var=layer.env_var,
                option=name,
            )
        case _:
            return SourceRef(kind=layer.layer, label=layer.layer, option=name)


def _make_step(
    *,
    step_id: str,
    phase: str,
    scope: str,
    platform: str,
    group: str,
    command: str,
    runner: str,
    trace: OptionTrace,
    source: SourceRef,
    target: str | None = None,
    anchor_target: str | None = None,
    argv: tuple[str, ...] | None = None,
    shared: bool = False,
    configurable: bool = True,
) -> PlanStep:
    return PlanStep(
        step_id=step_id,
        phase=phase,
        scope=scope,
        platform=platform,
        group=group,
        target=target,
        anchor_target=anchor_target,
        shared=shared,
        configurable=configurable,
        runner=runner,
        command=command,
        argv=argv,
        source=source,
        trace=trace.layers,
    )


def _arch_from_identifier(identifier: str, platform: str, config: Any) -> str | None:
    arch_field = getattr(config, "arch", None)
    if isinstance(arch_field, str):
        return arch_field
    if platform == "windows":
        if identifier.endswith(("win_amd64", "AMD64")):
            return "AMD64"
        if identifier.endswith(("win_arm64", "ARM64")):
            return "ARM64"
        if identifier.endswith("win32"):
            return "x86"

    tag_markers = (
        "-macosx_",
        "-manylinux_",
        "-musllinux_",
        "-pyodide_",
        "-android_",
        "-ios_",
    )
    for marker in tag_markers:
        if marker not in identifier:
            continue
        suffix = identifier.split(marker, 1)[1]
        if marker in {"-manylinux_", "-musllinux_"}:
            return suffix.rsplit("_", 1)[-1]
        return suffix
    return None


def _architecture_matches(platform: str, config: Any, architectures: Any) -> bool:
    identifier: str = config.identifier
    if platform == "windows":
        arch_field = getattr(config, "arch", None)
        mapped = {"32": "x86", "64": "AMD64", "ARM64": "ARM64"}.get(str(arch_field))
        if mapped is not None:
            return any(arch.value == mapped for arch in architectures)
    return any(identifier.endswith(arch.value) for arch in architectures)


def _is_key_line(line: str, key: str) -> bool:
    return re.match(rf"\s*{re.escape(key)}\s*=", line) is not None


def _find_toml_line(
    text: str | None,
    key: str,
    *,
    section: str | None = None,
    override_index: int | None = None,
) -> int | None:
    """Best-effort 1-based line number for a TOML key, for review citations."""
    if text is None:
        return None
    lines = text.splitlines()

    override_headers = [
        index
        for index, line in enumerate(lines)
        if line.strip().startswith("[[") and "cibuildwheel.overrides" in line
    ]
    if override_index is not None:
        if override_index >= len(override_headers):
            return None
        start = override_headers[override_index]
        next_header = next(
            (
                index
                for index in range(start + 1, len(lines))
                if lines[index].lstrip().startswith("[")
            ),
            len(lines),
        )
        for index in range(start + 1, next_header):
            if _is_key_line(lines[index], key):
                return index + 1
        return start + 1

    current_section = ""
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("["):
            current_section = stripped.strip("[]").strip()
            continue
        if section is not None and current_section != section:
            continue
        if _is_key_line(line, key):
            return index + 1
    return None


def format_plan_review(plan: BuildPlan) -> str:
    """Render a plain-text, approver-friendly view of the plan."""
    lines: list[str] = []
    lines.append(f"cibuildwheel build-step review plan — platform={plan.platform}")
    lines.append(f"config: {plan.config_file or '(none; defaults only)'}")
    lines.append("")

    sel = plan.selection
    lines.append("Selection sources:")
    lines.append(
        f"  build patterns : {sel.build.resolved!r}  <- {sel.build.effective_source.label}"
    )
    lines.append(f"  skip patterns   : {sel.skip.resolved!r}  <- {sel.skip.effective_source.label}")
    lines.append(
        f"  archs           : {sel.archs.resolved!r}  <- {sel.archs.effective_source.label}"
    )
    lines.append(
        f"  enable groups   : {sel.enable.resolved!r}  <- {sel.enable.effective_source.label}"
    )
    if sel.requires_python is not None:
        lines.append(f"  requires-python : {sel.requires_python.label}")
    lines.append("")

    lines.append(f"Override rules ({len(plan.overrides)}):")
    for override in plan.overrides:
        matched = ", ".join(override.matched_identifiers) or "(no selected target)"
        lines.append(
            f"  [{override.index}] select={override.select!r} matched=[{matched}] "
            f"@ {override.source.path or ''}:{override.source.line or '?'}"
        )
        for key, value in override.options.items():
            lines.append(f"        {key} = {value!r}")
    lines.append("")

    lines.append(
        f"Platform-shared preparation ({len(plan.platform_steps)} step(s), once per platform group):"
    )
    for step in plan.platform_steps:
        lines.append(f"  - [{step.phase}] {step.command}")
        lines.append(f"      source: {step.source.label}")
        lines.append(f"      convention: runs once, anchored at first target {step.anchor_target}")
    lines.append("")

    lines.append(f"Selected targets ({len(plan.targets)}):")
    for target in plan.targets:
        lines.append(
            f"  {target.order + 1}. {target.identifier} (arch={target.arch}, frontend={target.build_frontend})"
        )
        lines.extend(
            [
                f"       env {env_record.name}={env_record.value!r} "
                f"<- {env_record.source.label}"
                for env_record in target.environment_sources
            ]
        )
        for step in target.steps:
            origin = "override" if step.source.kind == "override" else step.source.kind
            lines.append(f"       - [{step.phase}/{step.runner}] ({origin}) {step.command}")
            lines.append(f"           source: {step.source.label}")
    lines.append("")

    lines.append(f"Excluded candidates ({len(plan.excluded)}):")
    for excluded in plan.excluded:
        reason = excluded.reasons[0]
        source_label = reason.source.label if reason.source is not None else "?"
        lines.append(f"  - {excluded.identifier}: {reason.code} — {reason.detail}")
        lines.append(f"      source: {source_label}")

    if plan.notes:
        lines.append("")
        lines.append("Notes:")
        lines.extend(f"  * {note}" for note in plan.notes)

    return "\n".join(lines)
