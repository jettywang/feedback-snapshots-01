"""Explainable description of the effective validator selection for a run.

A small number of build-group projects pass their own validator class via
``--validator-class``.  The choices made while constructing the validator
(schema dialect, custom class, adapted keyword callbacks, format checks) are
otherwise implicit inside :mod:`check_jsonschema.schema_loader`.

This module turns that selection into a stable, serializable profile which can
be printed with ``--explain-validation`` and attached to drill evidence.  The
same stable tokens are used by the failure path so that an operator can tell
apart "the custom validator never ran" from "the built-in (old) path ran and
passed".
"""

from __future__ import annotations

import dataclasses
import typing as t

import jsonschema
import jsonschema.validators

from .formats import FormatOptions
from .regex_variants import RegexImplementation

PROFILE_HEADER = "check-jsonschema validation selection"

SELECTION_CUSTOM = "custom-class"
SELECTION_BUILTIN = "builtin-dialect"

# Stable, grep-able status token emitted when a user-supplied validator class
# cannot be adapted or initialized.  The state suffix is the contract used by
# the on-call drill and the deployment runbook.
CUSTOM_LOAD_FAILURE_TAG = "check-jsonschema validator load failure"
CUSTOM_NOT_RUN_STATE = "custom-validation-not-run"


def callable_location(func: t.Callable[..., t.Any]) -> tuple[str, str]:
    """Return ``(dotted location, defining module)`` for a keyword/check callable.

    Bound methods and closures are unwrapped to their underlying function so
    that recorder callbacks and ``check_jsonschema`` wrappers are identifiable.
    """
    target = getattr(func, "__func__", func)
    module = getattr(target, "__module__", "") or ""
    qualname = getattr(target, "__qualname__", None) or getattr(
        target, "__name__", repr(target)
    )
    return f"{module}.{qualname}", module


def dotted_class(cls: type[t.Any] | t.Any) -> str:
    klass = cls if isinstance(cls, type) else type(cls)
    module = getattr(klass, "__module__", "?")
    qualname = getattr(klass, "__qualname__", klass.__name__)
    return f"{module}.{qualname}"


def resolve_dialect(schema: dict[str, t.Any]) -> tuple[str | None, str]:
    """Return the declared ``$schema`` URI and the class ``validator_for`` picks.

    The default mirrors :func:`check_jsonschema.formats.get_base_format_checker`:
    an unrecognized or absent dialect falls back to the newest draft.
    """
    dialect = schema.get("$schema")
    if dialect is not None and not isinstance(dialect, str):
        dialect = None
    # mirror formats.get_base_format_checker: mypy does not equate a concrete
    # validator class with the `type[Validator]` protocol parameter
    default_validator_cls: type[jsonschema.Validator] = (
        jsonschema.Draft202012Validator  # type: ignore[assignment]
    )
    dialect_class = jsonschema.validators.validator_for(
        schema,
        default=default_validator_cls,
    )
    return dialect, dotted_class(dialect_class)


def _keyword_extensions(
    validator_cls: type[jsonschema.protocols.Validator],
) -> tuple[dict[str, str], ...]:
    """Inventory keyword validators which do not come from the jsonschema library.

    Each entry records the rule keyword the callable is registered for and the
    callable's location.  This is the precise list of "rule callback positions"
    that a supplied class contributes after check-jsonschema's own adaptation.
    """
    entries: list[dict[str, str]] = []
    for keyword, callback in sorted(validator_cls.VALIDATORS.items()):
        location, module = callable_location(callback)
        if module.startswith("jsonschema."):
            continue
        if module.startswith("check_jsonschema."):
            origin = "check-jsonschema adaptation"
        else:
            origin = "custom validator class"
        entries.append({"keyword": keyword, "callable": location, "origin": origin})
    return tuple(entries)


def _format_checks(
    format_checker: jsonschema.FormatChecker | None,
) -> tuple[dict[str, str], ...]:
    """Inventory the format checks active on the constructed checker."""
    if format_checker is None:
        return ()
    entries: list[dict[str, str]] = []
    for format_name in sorted(format_checker.checkers):
        registration = format_checker.checkers[format_name]
        callback = registration[0] if isinstance(registration, tuple) else registration
        location, module = callable_location(callback)
        if module.startswith("check_jsonschema."):
            origin = "check-jsonschema enhancement"
        elif module.startswith("jsonschema."):
            origin = "jsonschema builtin"
        else:
            origin = "custom format check"
        entries.append({"format": format_name, "callable": location, "origin": origin})
    return tuple(entries)


@dataclasses.dataclass(frozen=True)
class ValidationProfile:
    """Effective validation choices for one schema loader run."""

    schema_mode: str
    schema_path: str | None
    dialect_uri: str | None
    dialect_validator: str
    selection: str
    requested_validator: str | None
    effective_validator: str
    adaptation_wrappers: tuple[str, ...]
    keyword_extensions: tuple[dict[str, str], ...]
    formats_enabled: bool
    regex_variant: str
    disabled_formats: tuple[str, ...]
    format_checks: tuple[dict[str, str], ...]
    fill_defaults: bool

    def to_dict(self) -> dict[str, t.Any]:
        return dataclasses.asdict(self)

    def render_text(self) -> str:
        lines = [f"{PROFILE_HEADER}:"]

        def add(key: str, value: str) -> None:
            lines.append(f"  {key}: {value}")

        add("schema_mode", self.schema_mode)
        add("schema_path", self.schema_path or "-")
        add(
            "dialect_uri",
            self.dialect_uri or "(not declared; validator_for default = latest draft)",
        )
        add("dialect_validator", self.dialect_validator)
        add("validator_selection", self.selection)
        if self.requested_validator is not None:
            add("validator_requested", self.requested_validator)
        add("validator_effective", self.effective_validator)
        add(
            "adaptation_wrappers",
            ", ".join(self.adaptation_wrappers) if self.adaptation_wrappers else "-",
        )
        add("fill_defaults", "true" if self.fill_defaults else "false")
        add("formats_enabled", "true" if self.formats_enabled else "false")
        add("regex_variant", self.regex_variant)
        add(
            "formats_disabled",
            ", ".join(self.disabled_formats) if self.disabled_formats else "-",
        )

        if self.keyword_extensions:
            add("keyword_callbacks", f"{len(self.keyword_extensions)} non-jsonschema")
            for entry in self.keyword_extensions:
                lines.append(
                    "    - "
                    f"rule={entry['keyword']} callback={entry['callable']} "
                    f"({entry['origin']})"
                )
        else:
            add("keyword_callbacks", "none (stock jsonschema keyword rules)")

        if self.format_checks:
            add("format_checks", f"{len(self.format_checks)} active")
            for entry in self.format_checks:
                lines.append(
                    "    - "
                    f"format={entry['format']} check={entry['callable']} "
                    f"({entry['origin']})"
                )
        else:
            add("format_checks", "none (format checking disabled)")

        return "\n".join(lines)


def build_profile(
    *,
    schema_mode: str,
    schema_path: str | None,
    schema: dict[str, t.Any],
    requested_class: type[jsonschema.protocols.Validator] | None,
    effective_class: type[jsonschema.protocols.Validator],
    format_opts: FormatOptions,
    regex_impl: RegexImplementation,
    format_checker: jsonschema.FormatChecker | None,
    fill_defaults: bool,
    requested_spec: str | None = None,
) -> ValidationProfile:
    dialect_uri, dialect_class = resolve_dialect(schema)

    wrappers: list[str] = []
    if fill_defaults:
        wrappers.append("fill-defaults:properties")
    # the regex variant always replaces 'pattern'/'patternProperties' callables
    wrappers.append(f"pattern-keywords:{regex_impl.variant.value}")

    if requested_spec is not None:
        requested_label: str | None = requested_spec
    elif requested_class is not None:
        requested_label = dotted_class(requested_class)
    else:
        requested_label = None

    return ValidationProfile(
        schema_mode=schema_mode,
        schema_path=schema_path,
        dialect_uri=dialect_uri,
        dialect_validator=dialect_class,
        selection=(
            SELECTION_CUSTOM if requested_class is not None else SELECTION_BUILTIN
        ),
        requested_validator=requested_label,
        effective_validator=dotted_class(effective_class),
        adaptation_wrappers=tuple(wrappers),
        keyword_extensions=_keyword_extensions(effective_class),
        formats_enabled=format_opts.enabled,
        regex_variant=regex_impl.variant.value,
        disabled_formats=tuple(format_opts.disabled_formats),
        format_checks=_format_checks(format_checker),
        fill_defaults=fill_defaults,
    )


def render_custom_validator_failure(
    *, specifier: str | None, phase: str, error: BaseException
) -> str:
    """Stable diagnostic for a custom class that resolved but did not build.

    The message explicitly states that validation by the custom class did not
    run and that check-jsonschema never silently falls back to the built-in
    validator, so the record cannot be mistaken for an old-path pass.
    """
    return (
        f"[{CUSTOM_LOAD_FAILURE_TAG}] status=failed state={CUSTOM_NOT_RUN_STATE} "
        f"phase={phase} validator={specifier or '?'} "
        f"error={type(error).__name__}: {error}\n"
        "  The custom validator did not run any rule callback and "
        "check-jsonschema does not silently fall back to the built-in "
        "validator; this run produced no validation-pass verdict."
    )
