"""Offline, read-only preview of a security baseline against captured NETCONF data.

This module does not open a session and does not change how ``get`` /
``get-config`` request default values.  It interprets already-captured
``<data>`` payloads according to the ``with-defaults`` modes and datastore
capabilities a device advertises, then separates:

* values that are explicitly configured,
* values that are only supplied by the device default,
* values for which the captured data is not sufficient evidence.

The existing ``Get`` / ``GetConfig`` request path in
:mod:`ncclient.operations.retrieve` is intentionally untouched; callers still
use the same ``with_defaults`` modes to collect the snapshots.
"""

from dataclasses import dataclass
from typing import Any, Optional, Tuple

from lxml import etree

from ncclient.capabilities import Capabilities
from ncclient.xml_ import NETCONF_WITH_DEFAULTS_NS, to_ele

WITH_DEFAULTS_ATTR = "{%s}default" % NETCONF_WITH_DEFAULTS_NS

# Provenance of a value.
EXPLICIT = "explicit"
DEVICE_DEFAULT = "device_default"
ABSENT = "absent"
UNKNOWN = "unknown"

# Change-plan outcome.
NO_CHANGE = "no_change"
PROPOSE_CHANGE = "propose_change"
NEEDS_EVIDENCE = "needs_evidence"

_KNOWN_MODES = ("explicit", "report-all", "report-all-tagged", "trim")
_ABSENT_POLICIES = ("evidence", "compliant", "noncompliant")

_CANDIDATE_CAP = "urn:ietf:params:netconf:capability:candidate:1.0"
_WRITABLE_RUNNING_CAP = "urn:ietf:params:netconf:capability:writable-running:1.0"
_STARTUP_CAP = "urn:ietf:params:netconf:capability:startup:1.0"


def _localname(element):
    return etree.QName(element).localname


@dataclass(frozen=True)
class Snapshot:
    """A captured configuration payload together with how it was read.

    ``data`` may be a ``<data>`` element, a ``<rpc-reply>`` containing one, a
    bare configuration subtree, or their XML strings.  ``with_defaults`` is the
    exact mode used for the request (``None`` means the device's default
    filtering behaviour).

    The snapshot is read-only input: this class never sends a request.
    """

    datastore: str
    data: Any
    with_defaults: Optional[str] = None

    def __post_init__(self):
        mode = _normalise_mode(self.with_defaults)
        if mode is not None and mode not in _KNOWN_MODES:
            raise ValueError(
                "Unsupported with_defaults mode %r; expected one of %s or None"
                % (self.with_defaults, ", ".join(_KNOWN_MODES))
            )
        object.__setattr__(self, "with_defaults", mode)

    @classmethod
    def from_reply(cls, reply, datastore, with_defaults=None):
        """Build a snapshot from an existing ``GetReply`` / ``GetConfig`` reply.

        The reply was obtained through the unchanged request path; this helper
        only extracts its ``<data>`` element for offline comparison.
        """
        data = getattr(reply, "data_ele", reply)
        if data is None:
            raise ValueError("The reply contains no <data> element to preview")
        return cls(datastore=datastore, data=data, with_defaults=with_defaults)


def _normalise_mode(mode):
    if mode is None:
        return None
    return mode.strip().lower()


@dataclass(frozen=True)
class BaselineRule:
    """One security-baseline expectation.

    ``path`` is a slash-separated sequence of element local names below the
    ``<data>`` element.  Namespaces are ignored because the same model may be
    returned with different prefixes by different devices.

    ``expected`` is either a scalar compared after whitespace trimming (case is
    kept, except that ``true``/``false`` are normalised) or a callable taking
    the observed string value and returning a bool.

    ``on_absent`` controls what to do when an authoritative defaults-inclusive
    read proves the element is absent: ``"evidence"`` (default) asks for more
    information, ``"compliant"`` accepts absence, and ``"noncompliant"`` treats
    it as a missing secure setting.
    """

    path: str
    expected: Any
    description: str = ""
    on_absent: str = "evidence"

    def __post_init__(self):
        if not self.path or not any(part for part in self.path.split("/")):
            raise ValueError("BaselineRule.path must name at least one element")
        if self.on_absent not in _ABSENT_POLICIES:
            raise ValueError(
                "BaselineRule.on_absent must be one of %s"
                % ", ".join(_ABSENT_POLICIES)
            )


@dataclass(frozen=True)
class ReadStep:
    """A read the device capabilities say is needed for the preview."""

    datastore: str
    with_defaults: Optional[str]
    distinguishes_defaults: bool
    reason: str


@dataclass(frozen=True)
class ProposedChange:
    """A change that the preview can justify, with its target datastore."""

    path: str
    target: str
    desired: Optional[str]
    operation: str = "replace"


@dataclass(frozen=True)
class RuleResult:
    """The verdict for one baseline rule."""

    rule: BaselineRule
    classification: str
    decision: str
    observed_values: Tuple[str, ...] = ()
    evidence: Tuple[str, ...] = ()
    read_reason: str = ""
    datastore: Optional[str] = None
    datastore_reason: Optional[str] = None
    proposal: Optional[ProposedChange] = None
    note: Optional[str] = None

    def to_dict(self):
        return {
            "path": self.rule.path,
            "description": self.rule.description,
            "expected": _serialise_expected(self.rule.expected),
            "classification": self.classification,
            "decision": self.decision,
            "observed_values": list(self.observed_values),
            "evidence": list(self.evidence),
            "read_reason": self.read_reason,
            "datastore": self.datastore,
            "datastore_reason": self.datastore_reason,
            "proposal": None if self.proposal is None else {
                "path": self.proposal.path,
                "target": self.proposal.target,
                "desired": self.proposal.desired,
                "operation": self.proposal.operation,
            },
            "note": self.note,
        }


@dataclass
class CompliancePreview:
    """Machine-readable result of :func:`preview_baseline`."""

    source: str
    read_plan: Tuple[ReadStep, ...]
    results: Tuple[RuleResult, ...]
    provided_reads: Tuple[Tuple[str, Optional[str]], ...] = ()
    change_datastore: Optional[str] = None

    @property
    def summary(self):
        counts = {
            NO_CHANGE: 0,
            PROPOSE_CHANGE: 0,
            NEEDS_EVIDENCE: 0,
        }
        for result in self.results:
            counts[result.decision] += 1
        return counts

    @property
    def missing_reads(self):
        provided = set(self.provided_reads)
        return tuple(
            step for step in self.read_plan
            if (step.datastore, step.with_defaults) not in provided
        )

    def to_dict(self):
        return {
            "source": self.source,
            "change_datastore": self.change_datastore,
            "summary": self.summary,
            "read_plan": [
                {
                    "datastore": step.datastore,
                    "with_defaults": step.with_defaults,
                    "distinguishes_defaults": step.distinguishes_defaults,
                    "reason": step.reason,
                }
                for step in self.read_plan
            ],
            "missing_reads": [
                {
                    "datastore": step.datastore,
                    "with_defaults": step.with_defaults,
                    "reason": step.reason,
                }
                for step in self.missing_reads
            ],
            "results": [result.to_dict() for result in self.results],
        }


def _serialise_expected(expected):
    if callable(expected):
        return "<predicate>"
    return str(expected)


def _as_capabilities(capabilities):
    if isinstance(capabilities, Capabilities):
        return capabilities
    return Capabilities(list(capabilities))


def _with_defaults_modes(capabilities):
    """Return ``(basic_mode, supported_modes, reason)`` for a device.

    The parsing mirrors what ``Get``/``GetConfig`` validate against, but it only
    reads the advertised capability; it does not call the request path.
    """
    if ":with-defaults" not in capabilities:
        return None, [], (
            "Device does not advertise with-defaults; the server's default "
            "filtering behaviour is unspecified."
        )

    capability = capabilities[":with-defaults"]
    basic_mode = _normalise_mode(capability.parameters.get("basic-mode"))
    if basic_mode is None:
        return None, [], (
            "Device advertises with-defaults without basic-mode; no read mode "
            "can be validated."
        )

    also_supported = capability.parameters.get("also-supported", "")
    also_modes = [
        _normalise_mode(mode)
        for mode in also_supported.split(",")
        if _normalise_mode(mode)
    ]
    return basic_mode, list(dict.fromkeys([basic_mode] + also_modes)), ""


def build_read_plan(capabilities, source="running"):
    """Build the reads needed to separate explicit values from device defaults.

    The plan follows the modes the device actually advertises instead of
    assuming ``report-all-tagged`` is available.
    """
    capabilities = _as_capabilities(capabilities)
    basic_mode, modes, reason = _with_defaults_modes(capabilities)

    if basic_mode is None:
        return (
            ReadStep(
                source,
                None,
                False,
                reason + " A read without with-defaults is only useful for "
                "values whose provenance does not need to be separated.",
            ),
        )

    if "report-all-tagged" in modes:
        return (
            ReadStep(
                source,
                "report-all-tagged",
                True,
                "Device advertises report-all-tagged; one read marks every "
                "device default, so explicit and default values can be "
                "separated without a second request.",
            ),
        )

    if "report-all" in modes:
        if "explicit" in modes:
            return (
                ReadStep(
                    source,
                    "explicit",
                    True,
                    "Device advertises report-all without report-all-tagged; "
                    "read explicit first to establish the explicitly configured "
                    "values.",
                ),
                ReadStep(
                    source,
                    "report-all",
                    True,
                    "Then read report-all on the same datastore; values that "
                    "appear only here are device defaults. Two reads are needed "
                    "because the reported values are not tagged.",
                ),
            )
        return (
            ReadStep(
                source,
                "report-all",
                False,
                "Device advertises report-all but not explicit; default values "
                "are visible, but their provenance cannot be separated from "
                "explicit configuration.",
            ),
        )

    if "explicit" in modes:
        return (
            ReadStep(
                source,
                "explicit",
                False,
                "Device advertises explicit only; defaults are hidden, so "
                "absence from explicit data is not evidence that a secure "
                "default applies.",
            ),
        )

    return (
        ReadStep(
            source,
            "trim",
            False,
            "Device advertises trim only; trim does not reliably expose "
            "defaults, so default values cannot be separated from explicit "
            "ones.",
        ),
    )


def choose_change_datastore(capabilities, requested=None):
    """Return ``(datastore, reason)`` for a justified repair target."""
    capabilities = _as_capabilities(capabilities)
    if requested:
        return requested, "Caller selected the target datastore explicitly."

    if _CANDIDATE_CAP in capabilities or ":candidate" in capabilities:
        return "candidate", (
            "candidate is advertised; stage and validate the edit before commit "
            "so a rejected change cannot partially alter running."
        )
    if _WRITABLE_RUNNING_CAP in capabilities or ":writable-running" in capabilities:
        return "running", (
            "candidate is not advertised but writable-running is; the edit has "
            "to be applied directly to running."
        )
    if _STARTUP_CAP in capabilities or ":startup" in capabilities:
        return "startup", (
            "Only startup is advertised; the change is persisted to startup and "
            "needs activation or reload before it affects running."
        )
    return None, (
        "No candidate, writable-running, or startup capability is advertised; "
        "there is no documented writable datastore for a change."
    )


def _data_element(data):
    root = to_ele(data)
    if _localname(root) == "rpc-reply":
        for child in root:
            if _localname(child) == "data":
                return child
        return root
    return root


def _path_parts(path):
    return [part for part in path.strip("/").split("/") if part]


def _find_in_snapshot(snapshot, path):
    """Find rule matches, tolerating a bare (non-``<data>``) config root."""
    root = _data_element(snapshot.data)
    parts = _path_parts(path)

    # A bare configuration subtree may itself be the first path segment.
    if _localname(root) not in ("data", "rpc-reply"):
        if parts and _localname(root) == parts[0]:
            parts = parts[1:]

    nodes = [root]
    for part in parts:
        matches = []
        for node in nodes:
            for child in node:
                if isinstance(child.tag, str) and _localname(child) == part:
                    matches.append(child)
        nodes = matches
        if not nodes:
            return []
    return nodes


def _element_value(element):
    text = element.text
    if text is None:
        return ""
    return text.strip()


def _is_default_marked(element):
    for attribute, value in element.attrib.items():
        qname = etree.QName(attribute)
        if qname.localname != "default":
            continue
        if qname.namespace not in ("", NETCONF_WITH_DEFAULTS_NS):
            continue
        if value.strip().lower() in ("true", "1"):
            return True
    return False


def _normalise_value(value):
    if value is None:
        return None
    stripped = value.strip()
    if stripped.lower() in ("true", "false"):
        return stripped.lower()
    return stripped


def _matches_expected(expected, observed):
    if observed is None:
        return False
    if callable(expected):
        return bool(expected(observed))
    return _normalise_value(observed) == _normalise_value(str(expected))


def _all_match(expected, values):
    return bool(values) and all(_matches_expected(expected, value) for value in values)


def _evidence_label(snapshot, detail):
    mode = snapshot.with_defaults or "device-default-filtering"
    return "%s/%s: %s" % (snapshot.datastore, mode, detail)


def _collect(snapshots, path):
    """Split captured values into explicit, tagged-default, and full sets."""
    explicit = []
    defaults = []
    full = []
    ambiguous = []
    evidence = []

    for snapshot in snapshots:
        matches = _find_in_snapshot(snapshot, path)
        values = [_element_value(element) for element in matches]

        if snapshot.with_defaults == "report-all-tagged":
            tagged_defaults = [
                _element_value(element)
                for element in matches
                if _is_default_marked(element)
            ]
            tagged_explicit = [
                _element_value(element)
                for element in matches
                if not _is_default_marked(element)
            ]
            explicit.extend(tagged_explicit)
            defaults.extend(tagged_defaults)
            for value in tagged_explicit:
                evidence.append(_evidence_label(snapshot, "explicit value %r" % value))
            for value in tagged_defaults:
                evidence.append(
                    _evidence_label(snapshot, "with-defaults:default=true value %r" % value)
                )
        elif snapshot.with_defaults == "explicit":
            explicit.extend(values)
            if values:
                evidence.append(
                    _evidence_label(
                        snapshot,
                        "explicit value(s) %s" % ", ".join(repr(value) for value in values),
                    )
                )
        elif snapshot.with_defaults == "report-all":
            full.extend(values)
            evidence.append(
                _evidence_label(
                    snapshot,
                    "report-all value(s) %s" % ", ".join(repr(value) for value in values),
                )
            )
        else:
            ambiguous.extend(values)
            if values:
                evidence.append(
                    _evidence_label(
                        snapshot,
                        "value(s) with unresolved provenance %s"
                        % ", ".join(repr(value) for value in values),
                    )
                )

    return explicit, defaults, full, ambiguous, evidence


def _plan_reason_for(plan, modes_used, preferred=None):
    """Return the plan reason for the read that produced the decisive evidence."""
    candidates = [preferred] if preferred in modes_used else list(modes_used)
    for mode in candidates:
        for step in plan:
            if step.with_defaults == mode:
                return step.reason
    return plan[0].reason if plan else ""


def _proposal_for(rule, target, expected):
    desired = None if callable(expected) else str(expected)
    return ProposedChange(path=rule.path, target=target, desired=desired)


def _result_for(rule, *, classification, decision, values, evidence, plan,
                modes_used, datastore, datastore_reason, note=None,
                read_mode=None):
    proposal = None
    if decision == PROPOSE_CHANGE and datastore is not None:
        proposal = _proposal_for(rule, datastore, rule.expected)
    return RuleResult(
        rule=rule,
        classification=classification,
        decision=decision,
        observed_values=tuple(values),
        evidence=tuple(evidence),
        read_reason=_plan_reason_for(plan, modes_used, read_mode),
        datastore=datastore,
        datastore_reason=datastore_reason,
        proposal=proposal,
        note=note,
    )


def _evaluate(rule, snapshots, plan, datastore, datastore_reason):
    explicit, defaults, full, ambiguous, evidence = _collect(snapshots, rule.path)

    explicit_available = any(
        snapshot.with_defaults in ("explicit", "report-all-tagged")
        for snapshot in snapshots
    )
    defaults_available = any(
        snapshot.with_defaults in ("report-all", "report-all-tagged")
        for snapshot in snapshots
    )
    modes_used = tuple(
        dict.fromkeys(
            snapshot.with_defaults
            for snapshot in snapshots
            if snapshot.with_defaults is not None
        )
    )

    if full and not explicit_available:
        # report-all without a paired explicit read shows values but not their
        # provenance.
        ambiguous.extend(full)
        evidence = [
            item for item in evidence if "report-all value(s)" not in item
        ]
        evidence.extend(
            "report-all value %r has unresolved provenance because no explicit "
            "read was supplied" % value
            for value in full
        )
    elif full and explicit_available:
        # report-all minus explicit leaves values contributed by the device
        # default; a report-all repeat of explicit data is not a default.
        explicit_values = set(explicit)
        defaults.extend(value for value in full if value not in explicit_values)
        evidence.append(
            "report-all minus explicit leaves device-default value(s) %s"
            % (", ".join(repr(value) for value in defaults) or "<none>")
        )

    def emit(classification, decision, values, note, use_datastore,
             read_mode=None):
        return _result_for(
            rule,
            classification=classification,
            decision=decision,
            values=values,
            evidence=evidence,
            plan=plan,
            modes_used=modes_used,
            datastore=datastore if use_datastore else None,
            datastore_reason=datastore_reason if use_datastore else None,
            note=note,
            read_mode=read_mode,
        )

    if explicit:
        if _all_match(rule.expected, explicit):
            return emit(EXPLICIT, NO_CHANGE, explicit,
                        "Explicitly configured and compliant; no edit is required.",
                        False)
        if datastore is None:
            return emit(EXPLICIT, NEEDS_EVIDENCE, explicit,
                        "The explicit value violates the baseline, but no writable "
                        "datastore is advertised.", False)
        return emit(EXPLICIT, PROPOSE_CHANGE, explicit,
                    "The explicitly configured value violates the baseline.",
                    True)

    if defaults:
        if _all_match(rule.expected, defaults):
            return emit(DEVICE_DEFAULT, NO_CHANGE, defaults,
                        "Compliant through the device default; no explicit override "
                        "is required.", False, "report-all")
        if datastore is None:
            return emit(DEVICE_DEFAULT, NEEDS_EVIDENCE, defaults,
                        "The non-compliant device default needs an explicit override, "
                        "but no writable datastore is advertised.", False,
                        "report-all")
        return emit(DEVICE_DEFAULT, PROPOSE_CHANGE, defaults,
                    "The device default itself violates the baseline and must be "
                    "overridden explicitly.", True, "report-all")

    if ambiguous:
        if _all_match(rule.expected, ambiguous):
            return emit(UNKNOWN, NO_CHANGE, ambiguous,
                        "The observed value is compliant, but the read mode cannot "
                        "prove whether it is explicit or a device default.", False)
        if datastore is None:
            return emit(UNKNOWN, NEEDS_EVIDENCE, ambiguous,
                        "The observed value violates the baseline, but no writable "
                        "datastore is advertised.", False)
        return emit(UNKNOWN, PROPOSE_CHANGE, ambiguous,
                    "The observed value violates the baseline; provenance is unresolved "
                    "but the effective value already fails.", True)

    # No value was found.  Only a defaults-inclusive read proves absence;
    # otherwise the secure default may simply be hidden by the read mode.
    if defaults_available:
        if rule.on_absent == "compliant":
            return emit(ABSENT, NO_CHANGE, (),
                        "A defaults-inclusive read shows the element absent, and the "
                        "rule accepts absence.", False, "report-all")
        if rule.on_absent == "noncompliant":
            if datastore is None:
                return emit(ABSENT, NEEDS_EVIDENCE, (),
                            "The secure setting is absent, but no writable datastore "
                            "is advertised.", False, "report-all")
            return emit(ABSENT, PROPOSE_CHANGE, (),
                        "A defaults-inclusive read proves the secure setting is absent.",
                        True, "report-all")
        return emit(UNKNOWN, NEEDS_EVIDENCE, (),
                    "The element is absent even after a defaults-inclusive read; "
                    "confirm whether absence is acceptable.", False, "report-all")

    note = (
        "No defaults-inclusive read was supplied, so absence from explicit data "
        "does not prove the value is absent or that a secure default applies."
        if snapshots
        else "No snapshot for the source datastore was supplied."
    )
    return emit(UNKNOWN, NEEDS_EVIDENCE, (), note, False)


def preview_baseline(baseline, capabilities, snapshots=(), source="running",
                     change_datastore=None):
    """Preview a security baseline entirely offline.

    :param baseline: iterable of :class:`BaselineRule` (or mappings with the
        same keys).
    :param capabilities: capability URI list, or a
        :class:`~ncclient.capabilities.Capabilities` object, as advertised by
        the device.
    :param snapshots: iterable of :class:`Snapshot` captured earlier with the
        unchanged ``Get`` / ``GetConfig`` request path.
    :param source: datastore whose snapshots are compared (default ``running``).
    :param change_datastore: optional explicit edit target; otherwise chosen
        from candidate, writable-running, and startup capabilities.

    :returns: :class:`CompliancePreview`
    """
    capabilities_obj = _as_capabilities(capabilities)

    rules = []
    for item in baseline:
        if isinstance(item, BaselineRule):
            rules.append(item)
        else:
            rules.append(BaselineRule(**item))

    normalised_snapshots = [
        snapshot if isinstance(snapshot, Snapshot) else Snapshot(**snapshot)
        for snapshot in snapshots
    ]
    source_snapshots = [
        snapshot for snapshot in normalised_snapshots if snapshot.datastore == source
    ]

    plan = build_read_plan(capabilities_obj, source=source)
    datastore, datastore_reason = choose_change_datastore(
        capabilities_obj, requested=change_datastore
    )

    results = tuple(
        _evaluate(rule, source_snapshots, plan, datastore, datastore_reason)
        for rule in rules
    )

    return CompliancePreview(
        source=source,
        read_plan=plan,
        results=results,
        provided_reads=tuple(
            (snapshot.datastore, snapshot.with_defaults)
            for snapshot in source_snapshots
        ),
        change_datastore=datastore,
    )
