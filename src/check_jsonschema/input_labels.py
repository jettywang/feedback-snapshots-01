"""
Public labels for validation inputs.

When validation logs are shared across teams, the absolute paths of files on
a build machine must not be published.  A validation plan can assign each
input a *public label*: reporters identify the input by that label while the
real source location remains attached to the identity for internal
troubleshooting (opt in with ``--show-source``).

The identity of every input is resolved exactly once at the input layer (see
:mod:`check_jsonschema.instance_loader`).  Label bindings are matched to the
input source, never to its position on the command line, so reordering inputs
cannot cross-wire diagnostics.  Standard input (``-``) receives its own
stable identity within the plan even though it has no path.
"""

from __future__ import annotations

import json
import pathlib
import typing as t
from dataclasses import dataclass

import click
import yaml

STDIN_SOURCE_KEYS: tuple[str, ...] = ("-", "stdin", "<stdin>")


@dataclass(frozen=True)
class InputIdentity:
    """The stable identity of one input within a single validation plan."""

    public: str
    source: str
    index: int = 0
    is_stdin: bool = False
    resolved: str | None = None
    labeled: bool = False


def canonical_source(source: str) -> str:
    """Normalize a filesystem source for label matching.

    The raw CLI spelling is matched first; this canonical form additionally
    lets a label binding match regardless of ``./`` prefixes or symlink layout.
    Standard input is canonicalized to ``"-"``.
    """
    if source in STDIN_SOURCE_KEYS:
        return "-"
    try:
        return str(pathlib.Path(source).expanduser().resolve(strict=False))
    except OSError:
        return str(pathlib.Path(source).expanduser())


def parse_label_spec(spec: str) -> tuple[str, str]:
    """Parse a ``SOURCE=LABEL`` ``--label`` value."""
    if "=" not in spec:
        raise click.UsageError(
            f"Invalid --label value {spec!r}: expected 'SOURCE=LABEL', where "
            "SOURCE is the input path as passed to check-jsonschema (or '-' "
            "for standard input) and LABEL is the public, shareable name."
        )
    source, label = spec.split("=", 1)
    source = source.strip()
    label = label.strip()
    if not source or not label:
        raise click.UsageError(
            f"Invalid --label value {spec!r}: both SOURCE and LABEL must be "
            "non-empty, in the form 'SOURCE=LABEL'."
        )
    return source, label


def load_labels_file(path: str) -> dict[str, str]:
    """Load a source-to-label mapping from a JSON or YAML labels file."""
    labels_path = pathlib.Path(path)
    try:
        text = labels_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise click.UsageError(f"Cannot read --labels-file {path!r}: {exc}") from exc

    data: t.Any
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise click.UsageError(
                f"--labels-file {path!r} is not valid JSON or YAML: {exc}"
            ) from exc

    assignments: dict[str, str] = {}
    if isinstance(data, dict):
        for source, label in data.items():
            assignments[str(source)] = str(label)
    elif isinstance(data, list):
        for entry in data:
            if (
                not isinstance(entry, dict)
                or "source" not in entry
                or "label" not in entry
            ):
                raise click.UsageError(
                    f"--labels-file {path!r} list entries must be objects with "
                    "'source' and 'label' keys."
                )
            assignments[str(entry["source"])] = str(entry["label"])
    else:
        raise click.UsageError(
            f"--labels-file {path!r} must contain a mapping of source to label "
            "or a list of {'source': ..., 'label': ...} entries."
        )
    return assignments


class InputLabelPlan:
    """Resolve public labels for the inputs of one validation run."""

    def __init__(self, assignments: t.Mapping[str, str] | None = None) -> None:
        self._raw: dict[str, str] = {}
        self._canonical: dict[str, str] = {}
        for source, label in (assignments or {}).items():
            self.add_assignment(source, label)

    @classmethod
    def from_options(
        cls,
        label_specs: t.Sequence[str] = (),
        labels_file: str | None = None,
    ) -> InputLabelPlan:
        assignments: dict[str, str] = {}
        if labels_file:
            assignments.update(load_labels_file(labels_file))
        for spec in label_specs:
            source, label = parse_label_spec(spec)
            previous = assignments.get(source)
            if previous is not None and previous != label:
                raise click.UsageError(
                    f"Conflicting labels for source {source!r}: "
                    f"{previous!r} from --labels-file and {label!r} from --label."
                )
            assignments[source] = label
        return cls(assignments)

    def add_assignment(self, source: str, label: str) -> None:
        self._raw[source] = label
        self._canonical[canonical_source(source)] = label

    def label_for(self, raw_source: str, *, is_stdin: bool) -> str | None:
        if raw_source in self._raw:
            return self._raw[raw_source]
        if is_stdin:
            for key in STDIN_SOURCE_KEYS:
                if key in self._raw:
                    return self._raw[key]
            return self._canonical.get("-")
        return self._canonical.get(canonical_source(raw_source))

    def identity_for(
        self, raw_source: str, index: int, *, is_stdin: bool = False
    ) -> InputIdentity:
        label = self.label_for(raw_source, is_stdin=is_stdin)
        if label is not None:
            return InputIdentity(
                public=label,
                source=raw_source,
                index=index,
                is_stdin=is_stdin,
                resolved=None if is_stdin else canonical_source(raw_source),
                labeled=True,
            )
        if is_stdin:
            return InputIdentity(
                public="<stdin>",
                source=raw_source,
                index=index,
                is_stdin=True,
            )
        return InputIdentity(
            public=raw_source,
            source=raw_source,
            index=index,
            resolved=canonical_source(raw_source),
        )

    def validate_unique(self, identities: t.Sequence[InputIdentity]) -> None:
        seen: dict[str, InputIdentity] = {}
        for identity in identities:
            other = seen.get(identity.public)
            if other is not None:
                raise click.UsageError(
                    f"Duplicate public input label {identity.public!r} is bound "
                    f"to both {other.source!r} and {identity.source!r}. Every "
                    "input in a validation plan needs a distinct public label "
                    "so diagnostics can be correlated without mixing sources."
                )
            seen[identity.public] = identity
