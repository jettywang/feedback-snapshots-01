# Copyright 2026 ncclient contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Optional pre-commit publish guard.

Approved security configuration is often queued for a fleet of devices.
The baseline on a device can change while the change is waiting in the
queue, so the approval preconditions have to be re-checked against the
*actual* datastore on each device immediately before the change becomes
effective.

The guard deliberately builds on the existing :meth:`Manager.get`,
:meth:`Manager.validate` and :meth:`Manager.commit` operations. It never raises
when a precondition cannot be confirmed: the device is reported as *held* for
manual review instead, and -- crucially -- no ``commit`` is sent.

Two effective datastores are distinguished explicitly:

* ``candidate`` holds staged modifications that are not yet effective; a
  ``commit`` RPC is required to promote them into ``running``.
* ``running`` is the effective configuration. Devices advertising only
  ``:writable-running`` take effect directly through ``edit-config`` and have
  no ``commit`` RPC at all.
"""

from io import BytesIO

from lxml import etree

from ncclient.xml_ import to_ele

# Publish outcomes reported on :class:`PublishReceipt`.
STATUS_HELD = "held"
"The change was not confirmed; see the receipt for the reason."

STATUS_COMMITTED = "committed"
"A ``candidate`` datastore change was promoted with a ``commit``."

STATUS_APPLIED = "applied"
"The change was written straight to ``running`` (``:writable-running``)."

CANDIDATE = "candidate"
RUNNING = "running"


def config_fingerprint(data_ele):
    """Return a stable canonical fingerprint of a ``<data>`` element.

    Two datastore contents that differ only in insignificant whitespace or
    element serialization produce the same fingerprint. ``None`` is returned
    when no data element is available.
    """
    if data_ele is None:
        return None
    parser = etree.XMLParser(remove_blank_text=True)
    element = etree.fromstring(etree.tostring(data_ele), parser=parser)
    try:
        return etree.tostring(element, method="c14n")
    except Exception:
        buffer = BytesIO()
        element.getroottree().write_c14n(buffer)
        return buffer.getvalue()


class PreconditionResult:
    """Outcome of evaluating one :class:`Precondition` against real data."""

    def __init__(self, name, ok, reason=None):
        self.name = name
        self.ok = ok
        self.reason = reason

    @classmethod
    def satisfied(cls, name):
        return cls(name, True)

    @classmethod
    def unsatisfied(cls, name, reason):
        return cls(name, False, reason)

    def __repr__(self):
        state = "ok" if self.ok else "unsatisfied"
        return "PreconditionResult(name=%r, %s, reason=%r)" % (
            self.name, state, self.reason)


class Precondition:
    """A named approval precondition evaluated against actual datastore data.

    *check* is a callable taking the ``<data>`` element returned by ``get`` and
    returning a :class:`PreconditionResult`.
    """

    def __init__(self, name, check, description=None):
        self.name = name
        self.check = check
        self.description = description

    def evaluate(self, data_ele):
        result = self.check(data_ele)
        if isinstance(result, PreconditionResult):
            return result
        if result:
            return PreconditionResult.satisfied(self.name)
        return PreconditionResult.unsatisfied(
            self.name, "precondition '%s' was not met" % self.name)


def xpath_precondition(name, expression, namespaces=None, description=None):
    """Build a :class:`Precondition` satisfied when *expression* matches.

    The XPath expression is evaluated against the ``<data>`` element of
    a ``get`` reply. A non-empty result (or a boolean ``true``) means the
    precondition holds. *namespaces* is passed through to
    :meth:`lxml.etree._Element.xpath`.
    """

    def check(data_ele):
        matched = data_ele.xpath(expression, namespaces=namespaces or {})
        if bool(matched):
            return PreconditionResult.satisfied(name)
        return PreconditionResult.unsatisfied(
            name,
            "xpath %r did not match the effective datastore" % expression)

    return Precondition(name, check, description)


class PublishReceipt:
    """Per-device record of a guarded publish attempt.

    The receipt makes the distinction between a staged candidate modification
    and configuration that is actually effective explicit through
    :attr:`candidate_modified`, :attr:`commit_issued` and :attr:`effective`.
    """

    def __init__(self, device=None):
        self.device = device
        self.status = STATUS_HELD
        self.edit_target = None
        self.edit_issued = False
        self.candidate_modified = False
        self.validated = False
        self.commit_issued = False
        self.effective = False
        self.allowed_datastore = None
        self.commit_datastore = None
        self.effective_datastore = None
        self.held_reason = None
        self.precondition_results = []
        self.baseline_fingerprint = None
        self.observed_fingerprint = None
        self.rpc_calls = []

    @property
    def held(self):
        "Whether the change is waiting for manual confirmation."
        return self.status == STATUS_HELD

    def to_dict(self):
        return dict(
            device=self.device,
            status=self.status,
            edit_target=self.edit_target,
            edit_issued=self.edit_issued,
            candidate_modified=self.candidate_modified,
            validated=self.validated,
            commit_issued=self.commit_issued,
            effective=self.effective,
            allowed_datastore=self.allowed_datastore,
            commit_datastore=self.commit_datastore,
            effective_datastore=self.effective_datastore,
            held_reason=self.held_reason,
            precondition_results=[
                (result.name, result.ok, result.reason)
                for result in self.precondition_results
            ],
            baseline_fingerprint=self.baseline_fingerprint,
            observed_fingerprint=self.observed_fingerprint,
            rpc_calls=list(self.rpc_calls),
        )

    def __repr__(self):
        return (
            "PublishReceipt(device=%r, status=%r, "
            "allowed_datastore=%r, held_reason=%r)"
            % (self.device, self.status, self.allowed_datastore,
               self.held_reason))


def _extract_data(reply):
    """Return the ``<data>`` element from either a GetReply or an NCElement."""
    if reply is None:
        return None
    data_ele = getattr(reply, "data_ele", None)
    if data_ele is not None:
        return data_ele
    data_xml = getattr(reply, "data_xml", None)
    if data_xml is not None:
        return to_ele(data_xml)
    return None


class PublishGuard:
    """Re-check approval preconditions against the live datastore before
    commit.

    *manager* is a connected :class:`~ncclient.manager.Manager`.

    *preconditions* is an optional list of :class:`Precondition` objects
    evaluated against the effective (``running``) datastore.

    *baseline_fingerprint* is the fingerprint captured when the change was
    approved. When provided, the effective datastore is re-read immediately
    before commit and a mismatch (an in-flight baseline change) holds the
    publish. Fingerprints are produced with *fingerprint_fn* (default
    :func:`config_fingerprint`).

    *require_validate* ensures a ``validate`` confirmation is possible;
    when the server lacks the ``:validate`` capability the change is held
    instead of being committed.

    *filter* is an optional NETCONF filter forwarded to every ``get`` call, so
    only the subtree covered by the approval needs to be inspected.
    """

    def __init__(self, manager, preconditions=None, baseline_fingerprint=None,
                 fingerprint_fn=None, require_validate=True, filter=None,
                 device=None):
        self._manager = manager
        self._preconditions = list(preconditions or [])
        self._baseline_fingerprint = baseline_fingerprint
        self._fingerprint_fn = fingerprint_fn or config_fingerprint
        self._require_validate = require_validate
        self._filter = filter
        self._device = device

    def _has_capability(self, capability):
        return capability in self._manager.server_capabilities

    def _read_effective(self, receipt):
        receipt.rpc_calls.append("get")
        reply = self._manager.get(filter=self._filter)
        if getattr(reply, "ok", True) is False:
            return None, reply
        return _extract_data(reply), reply

    def _evaluate_preconditions(self, data_ele):
        return [
            precondition.evaluate(data_ele)
            for precondition in self._preconditions
        ]

    def _hold(self, receipt, reason):
        receipt.status = STATUS_HELD
        receipt.held_reason = reason
        return receipt

    def _select_target(self, receipt, target):
        candidate_supported = self._has_capability(":candidate")
        writable_running = self._has_capability(":writable-running")
        if target is None:
            if candidate_supported:
                return CANDIDATE
            if writable_running:
                return RUNNING
            self._hold(
                receipt,
                "server advertises neither :candidate nor :writable-running; "
                "no datastore can accept the change")
            return None
        if target == CANDIDATE and not candidate_supported:
            self._hold(receipt, "server lacks the :candidate capability")
            return None
        if target == RUNNING and not writable_running:
            self._hold(
                receipt,
                "server lacks the :writable-running capability")
            return None
        return target

    def publish(self, config, target=None, **edit_kwargs):
        """Run the guarded publish flow and return a :class:`PublishReceipt`.

        *config* and *edit_kwargs* are forwarded to ``edit-config`` once (and
        only if) the preflight checks pass. *target* selects the edit
        datastore; when omitted the most capable datastore is selected based on
        the advertised server capabilities.
        """
        receipt = PublishReceipt(device=self._device)
        receipt.baseline_fingerprint = self._baseline_fingerprint

        target = self._select_target(receipt, target)
        if target is None:
            return receipt
        receipt.edit_target = target

        data_ele, _ = self._read_effective(receipt)
        receipt.effective_datastore = RUNNING
        if data_ele is None:
            return self._hold(
                receipt, "could not read the effective datastore")

        receipt.precondition_results = self._evaluate_preconditions(data_ele)
        unsatisfied = [r for r in receipt.precondition_results if not r.ok]
        if unsatisfied:
            return self._hold(
                receipt,
                "preconditions not met: %s" % "; ".join(
                    r.reason for r in unsatisfied))

        if target == RUNNING:
            return self._publish_to_running(receipt, config, **edit_kwargs)
        return self._publish_candidate(receipt, config, **edit_kwargs)

    def _publish_to_running(self, receipt, config, **edit_kwargs):
        if self._require_validate:
            if not self._has_capability(":validate"):
                return self._hold(
                    receipt,
                    "server lacks the :validate capability required to "
                    "confirm the change before editing running")
            receipt.rpc_calls.append("validate")
            self._manager.validate(source=config)
            receipt.validated = True

        receipt.rpc_calls.append("edit-config")
        self._manager.edit_config(config, target=RUNNING, **edit_kwargs)
        receipt.edit_issued = True
        receipt.allowed_datastore = RUNNING
        receipt.effective = True

        data_ele, _ = self._read_effective(receipt)
        if data_ele is not None:
            receipt.observed_fingerprint = self._fingerprint_fn(data_ele)
            receipt.precondition_results = \
                self._evaluate_preconditions(data_ele)
        receipt.status = STATUS_APPLIED
        return receipt

    def _publish_candidate(self, receipt, config, **edit_kwargs):
        receipt.rpc_calls.append("edit-config")
        self._manager.edit_config(config, target=CANDIDATE, **edit_kwargs)
        receipt.edit_issued = True
        receipt.candidate_modified = True

        if self._require_validate and not self._has_capability(":validate"):
            return self._hold(
                receipt,
                "candidate was staged but the server lacks the :validate "
                "capability; left for manual review and not committed")

        if self._has_capability(":validate"):
            receipt.rpc_calls.append("validate")
            self._manager.validate(source=CANDIDATE)
            receipt.validated = True

        data_ele, _ = self._read_effective(receipt)
        if data_ele is None:
            return self._hold(
                receipt, "could not re-read the effective datastore")

        receipt.observed_fingerprint = self._fingerprint_fn(data_ele)
        if self._baseline_fingerprint is not None and \
                receipt.observed_fingerprint != self._baseline_fingerprint:
            return self._hold(
                receipt,
                "effective datastore changed since approval (baseline drift); "
                "candidate modification kept but not committed")

        receipt.precondition_results = self._evaluate_preconditions(data_ele)
        unsatisfied = [r for r in receipt.precondition_results if not r.ok]
        if unsatisfied:
            return self._hold(
                receipt,
                "preconditions no longer met before commit: %s" % "; ".join(
                    r.reason for r in unsatisfied))

        receipt.rpc_calls.append("commit")
        self._manager.commit()
        receipt.commit_issued = True
        receipt.commit_datastore = CANDIDATE
        receipt.allowed_datastore = CANDIDATE
        receipt.effective = True
        receipt.status = STATUS_COMMITTED
        return receipt


def publish_fleet(jobs):
    """Run the guarded publish flow for a fleet of devices.

    *jobs* is an iterable of ``(guard, config)`` or
    ``(guard, config, target)`` tuples. Returns the list of
    :class:`PublishReceipt` objects in the same order, so callers can partition
    committed devices from devices held for review.
    """
    receipts = []
    for job in jobs:
        guard, config = job[0], job[1]
        target = job[2] if len(job) > 2 else None
        receipts.append(guard.publish(config, target=target))
    return receipts
