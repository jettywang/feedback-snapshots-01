"""Call-recording local validator for the check-jsonschema rollout drill.

This module is the "build-group custom schema validation class" stand-in used
by the on-call drill (``run_drill.py``).  It does not change validation
semantics beyond one deterministic authorization rule: any object property
named ``title`` whose string value contains ``FORBIDDEN`` is rejected with
``BUILD_GROUP_AUTHZ_DENIED``.  Every ``properties`` rule callback is appended
as a JSON event to the file named by ``RECORDER_LOG`` (one JSON object per
line), together with the validator class and schema dialect that were active
for that callback.

The same module also provides ``IncompatibleValidator``, a class which
imports and resolves successfully but does not implement the jsonschema
validator surface; it is used for the initialization-failure drill.

Run the drill with::

    .venv/bin/python drills/custom_validator/run_drill.py
"""

from __future__ import annotations

import json
import os
import time
import typing as t

import jsonschema
from jsonschema.validators import Draft202012Validator, extend

LOG_ENV = "RECORDER_LOG"

# In-memory mirror for processes which do not set RECORDER_LOG.
EVENTS: list[dict[str, t.Any]] = []


def _record(event: dict[str, t.Any]) -> None:
    event.setdefault("seq", int(time.time() * 1000))
    EVENTS.append(event)
    log_path = os.environ.get(LOG_ENV)
    if log_path:
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")


_record({"kind": "module-loaded", "module": __name__})

AUTHZ_RULE_NAME = "build-group:authz-title"
AUTHZ_MARKER = "FORBIDDEN"
AUTHZ_ERROR_MESSAGE = (
    "BUILD_GROUP_AUTHZ_DENIED: build-group authorization rule rejected title"
)


def recording_properties(
    validator: jsonschema.Validator,
    properties: dict[str, dict[str, t.Any]],
    instance: t.Any,
    schema: dict[str, t.Any],
) -> t.Iterator[jsonschema.ValidationError]:
    """Drop-in replacement for the stock ``properties`` keyword.

    Records the callback position and then delegates exactly like the stock
    keyword (descending into each present property subschema), so the drill
    observes the real rule path rather than a mock.
    """
    if not validator.is_type(instance, "object"):
        return

    properties_present = sorted(properties)
    _record(
        {
            "kind": "callback",
            "keyword": "properties",
            "callable": "recording_validator.recording_properties",
            "validator_class": (
                f"{type(validator).__module__}.{type(validator).__qualname__}"
            ),
            "validator_keyword_callable": (
                validator.VALIDATORS.get("properties").__qualname__
                if validator.VALIDATORS.get("properties") is not None
                else None
            ),
            "properties": properties_present,
            "schema_dialect": schema.get("$schema"),
            "schema_id": schema.get("$id"),
        }
    )

    for property_name, subschema in properties.items():
        if property_name not in instance:
            continue

        value = instance[property_name]
        if (
            property_name == "title"
            and isinstance(value, str)
            and AUTHZ_MARKER in value
        ):
            _record(
                {
                    "kind": "decision",
                    "verdict": "deny",
                    "rule": AUTHZ_RULE_NAME,
                    "property": property_name,
                    "value": value,
                    "validator_class": (
                        f"{type(validator).__module__}.{type(validator).__qualname__}"
                    ),
                }
            )
            yield jsonschema.exceptions.ValidationError(
                AUTHZ_ERROR_MESSAGE,
                validator=validator,
                validator_value=None,
                instance=value,
                schema=subschema,
            )

        yield from validator.descend(
            value,
            subschema,
            path=property_name,
            schema_path=property_name,
        )


# The stand-in for the build group's own validator class.  It is built with
# the documented jsonschema extension point, exactly as the real class is
# expected to be.  check-jsonschema wraps this class once more for the
# configured regex variant before instantiating it.
RecordingValidator = extend(
    Draft202012Validator,
    {"properties": recording_properties},
)
RecordingValidator.__name__ = "RecordingValidator"
RecordingValidator.__qualname__ = "RecordingValidator"


class IncompatibleValidator:
    """A resolvable class which is not a usable jsonschema validator.

    It deliberately has no ``VALIDATORS``/``META_SCHEMA`` surface.  Passing it
    via ``--validator-class`` fails while check-jsonschema adapts the class
    (``jsonschema.validators.extend`` reads ``validator.VALIDATORS``), which
    is the initialization-failure state the drill must surface as
    "custom validation did not run".
    """

    def __init__(self, *args: t.Any, **kwargs: t.Any) -> None:
        raise RuntimeError(
            "drill: IncompatibleValidator should never be instantiated directly"
        )
