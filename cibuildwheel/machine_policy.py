"""Release-machine protection policy for build environment variables.

The release machine declares which environment values it owns — the build
protection switches and the selected build target. Project configuration and
CI matrices contribute ordinary build options through the ``environment``
option (``CIBW_ENVIRONMENT`` or ``pyproject.toml``).

:class:`~cibuildwheel.environment.ParsedEnvironment` keeps evaluating
assignments in declaration order, but when a :class:`MachineProtectionPolicy`
is attached every assignment is adjudicated before it is applied:

* assignments to ordinary variables are allowed and may update the value;
* assignments to machine-protected names are denied and recorded with the
  configuration source, the raw assignment, the evaluated request and any
  variables the value references;
* the machine's authoritative value is retained in the environment handed to
  the build subprocess.

The same constraint applies to direct literal values (``SWITCH=0``) and to
indirect values that introduce other variables (``TARGET=$MATRIX_TARGET``).
"""

from __future__ import annotations

__lazy_modules__ = {"json", "tomllib"}

import dataclasses
import json
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from cibuildwheel import bashlex_eval
from cibuildwheel.errors import ConfigurationError
from cibuildwheel.logger import log

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

DecisionOutcome = Literal["allowed", "denied"]

#: Environment variable pointing at the release-machine policy declaration
#: (TOML or JSON). Set by the release machine before cibuildwheel starts.
MACHINE_POLICY_ENV_VAR = "CIBW_MACHINE_POLICY"

#: Comma-separated names of machine-protected variables whose authoritative
#: values are the ones present in the release-machine process environment.
MACHINE_PROTECTED_VARS_ENV_VAR = "CIBW_MACHINE_PROTECTED_VARS"

#: Optional JSONL path where every adjudication is appended as a decision record.
MACHINE_DECISION_LOG_ENV_VAR = "CIBW_MACHINE_DECISION_LOG"

DEFAULT_OWNER = "release-machine"


class ProtectedVariableOverrideError(ConfigurationError):
    """Raised in strict policy mode when a protected variable is overridden."""


@dataclasses.dataclass(frozen=True, kw_only=True)
class ProtectedVariable:
    """A value owned by the release machine, with its authoritative source."""

    name: str
    value: str
    source: str


@dataclasses.dataclass(frozen=True, kw_only=True)
class DecisionRecord:
    """One adjudication of a single environment assignment."""

    sequence: int
    outcome: DecisionOutcome
    variable: str
    source: str
    assignment: str
    requested_value: str
    references: tuple[str, ...]
    reason: str
    retained_value: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


class MachineProtectionPolicy:
    """Declares machine-owned variables and records allow/deny decisions."""

    def __init__(
        self,
        protected: Mapping[str, ProtectedVariable],
        *,
        owner: str = DEFAULT_OWNER,
        strict: bool = False,
        decision_log: str | Path | None = None,
    ) -> None:
        self._protected: dict[str, ProtectedVariable] = dict(protected)
        self.owner = owner
        self.strict = strict
        self.decision_log: Path | None = Path(decision_log) if decision_log is not None else None
        self.records: list[DecisionRecord] = []
        self._sequence = 0

    @classmethod
    def from_declaration(
        cls,
        path: str | Path,
        *,
        strict: bool = False,
        decision_log: str | Path | None = None,
    ) -> MachineProtectionPolicy:
        """Load a policy from a TOML (``.toml``) or JSON (``.json``) declaration."""
        declaration_path = Path(path)
        payload = declaration_path.read_bytes()
        if declaration_path.suffix.lower() == ".json":
            data = json.loads(payload)
        else:
            data = tomllib.loads(payload.decode("utf-8"))
        if not isinstance(data, Mapping):
            msg = f"Machine policy {declaration_path} must contain a table"
            raise ValueError(msg)
        return cls.from_mapping(
            data,
            source_hint=str(declaration_path),
            strict=strict,
            decision_log=decision_log,
        )

    @classmethod
    def from_mapping(
        cls,
        data: Mapping[str, Any],
        *,
        source_hint: str = "machine-policy",
        strict: bool = False,
        decision_log: str | Path | None = None,
    ) -> MachineProtectionPolicy:
        """Build a policy from the parsed declaration mapping.

        The declaration shape is::

            owner = "release-machine"
            [protected]
            NAME = "authoritative value"                       # plain string
            OTHER = { value = "v", source = "where it came from" }
        """
        owner = str(data.get("owner", DEFAULT_OWNER))
        protected_table = data.get("protected", {})
        if not isinstance(protected_table, Mapping):
            msg = f"Machine policy {source_hint!r} has an invalid 'protected' table"
            raise ValueError(msg)

        protected: dict[str, ProtectedVariable] = {}
        for name, spec in protected_table.items():
            variable_name = str(name)
            if isinstance(spec, str):
                protected[variable_name] = ProtectedVariable(
                    name=variable_name,
                    value=spec,
                    source=f"{owner}:{source_hint}",
                )
            elif isinstance(spec, Mapping):
                if "value" not in spec:
                    msg = f"Machine policy entry {variable_name!r} is missing 'value'"
                    raise ValueError(msg)
                protected[variable_name] = ProtectedVariable(
                    name=variable_name,
                    value=str(spec["value"]),
                    source=str(spec.get("source", f"{owner}:{source_hint}")),
                )
            else:
                msg = f"Machine policy entry {variable_name!r} must be a string or a table"
                raise ValueError(msg)

        return cls(
            protected,
            owner=owner,
            strict=strict,
            decision_log=decision_log,
        )

    @classmethod
    def from_environment(
        cls,
        env: Mapping[str, str],
        *,
        strict: bool = False,
    ) -> MachineProtectionPolicy | None:
        """Build the policy declared by the release-machine environment.

        Returns ``None`` when no machine protection is declared (no
        ``CIBW_MACHINE_POLICY`` and no ``CIBW_MACHINE_PROTECTED_VARS``).
        """
        decision_log = env.get(MACHINE_DECISION_LOG_ENV_VAR) or None
        policy_path = env.get(MACHINE_POLICY_ENV_VAR)
        if policy_path:
            policy = cls.from_declaration(policy_path, strict=strict, decision_log=decision_log)
            extra_names = [
                name.strip()
                for name in env.get(MACHINE_PROTECTED_VARS_ENV_VAR, "").split(",")
                if name.strip()
            ]
            for name in extra_names:
                if name not in policy._protected:
                    policy._protected[name] = ProtectedVariable(
                        name=name,
                        value=env.get(name, ""),
                        source=f"{DEFAULT_OWNER}:{MACHINE_PROTECTED_VARS_ENV_VAR}",
                    )
            return policy

        protected_names = [
            name.strip()
            for name in env.get(MACHINE_PROTECTED_VARS_ENV_VAR, "").split(",")
            if name.strip()
        ]
        if not protected_names:
            return None

        protected = {
            name: ProtectedVariable(
                name=name,
                value=env.get(name, ""),
                source=f"{DEFAULT_OWNER}:{MACHINE_PROTECTED_VARS_ENV_VAR}",
            )
            for name in protected_names
        }
        return cls(protected, strict=strict, decision_log=decision_log)

    @property
    def protected_names(self) -> frozenset[str]:
        return frozenset(self._protected)

    def is_protected(self, name: str) -> bool:
        return name in self._protected

    def authoritative_value(self, name: str) -> str:
        return self._protected[name].value

    def source_of(self, name: str) -> str:
        return self._protected[name].source

    def references_in(self, raw_value: str) -> tuple[str, ...]:
        return tuple(bashlex_eval.extract_parameter_names(raw_value))

    def machine_environment(self, environment: Mapping[str, str]) -> dict[str, str]:
        """Return a copy of ``environment`` with machine values asserted.

        The release machine's declaration is authoritative, so protected
        names are seeded with their declared values before project
        assignments are evaluated.
        """
        result = dict(environment)
        for name, protected in self._protected.items():
            result[name] = protected.value
        return result

    def adjudicate(
        self,
        *,
        name: str,
        raw_value: str,
        evaluated_value: str,
        source: str,
    ) -> DecisionRecord:
        """Adjudicate one assignment and append its decision record."""
        self._sequence += 1
        references = self.references_in(raw_value)
        assignment_text = f"{name}={raw_value}"
        protected = self._protected.get(name)

        if protected is None:
            record = DecisionRecord(
                sequence=self._sequence,
                outcome="allowed",
                variable=name,
                source=source,
                assignment=assignment_text,
                requested_value=evaluated_value,
                references=references,
                reason="ordinary variable; the configuration/matrix update is permitted",
            )
            self.records.append(record)
            self._write_record(record)
            return record

        style = "indirect value referencing other variables" if references else "direct value"
        reference_detail = f"; references {', '.join(references)}" if references else ""
        reason = (
            f"denied override of machine-protected variable {name!r} ({style}{reference_detail}); "
            f"machine source {protected.source!r} retains {protected.value!r}; "
            f"requesting source {source!r} is not authorized to change it"
        )
        record = DecisionRecord(
            sequence=self._sequence,
            outcome="denied",
            variable=name,
            source=source,
            assignment=assignment_text,
            requested_value=evaluated_value,
            references=references,
            reason=reason,
            retained_value=protected.value,
        )
        self.records.append(record)
        self._write_record(record)
        log.warning(record.reason)

        if self.strict:
            raise ProtectedVariableOverrideError(reason)
        return record

    def check_integrity(self, environment: Mapping[str, str]) -> list[str]:
        """Return human-readable problems when protected values drifted."""
        problems: list[str] = []
        for name, protected in self._protected.items():
            actual = environment.get(name)
            if actual != protected.value:
                problems.append(
                    f"protected variable {name!r} from {protected.source} must be "
                    f"{protected.value!r}; execution environment has {actual!r}"
                )
        return problems

    def records_for(self, outcome: DecisionOutcome) -> list[DecisionRecord]:
        return [record for record in self.records if record.outcome == outcome]

    def _write_record(self, record: DecisionRecord) -> None:
        if self.decision_log is None:
            return
        line = json.dumps(record.to_dict(), ensure_ascii=False, sort_keys=True)
        with self.decision_log.open("a", encoding="utf-8") as log_file:
            log_file.write(line + "\n")
