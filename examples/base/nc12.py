#!/usr/bin/env python
#
# Offline preview of a security baseline against already-captured NETCONF data.
#
# This example does not connect to any device.  It shows how the same baseline
# produces different read plans and change plans when devices advertise
# different with-defaults / datastore capabilities, and what a change plan looks
# like when the captured data is insufficient evidence.
#
# Run: python examples/base/nc12.py

from ncclient.compliance import (
    BaselineRule,
    Snapshot,
    preview_baseline,
)


def _data(body, tagged=False):
    extra = (
        ' xmlns:wd="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults"'
        if tagged else ""
    )
    return (
        '<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"%s>%s</data>'
        % (extra, body)
    )


BASELINE = [
    BaselineRule("system/ssh/enabled", "true", "SSH server enabled"),
    BaselineRule("system/ssh/max-sessions", "2", "SSH session limit"),
    BaselineRule("system/logging/console", "false", "Console logging disabled"),
]


def show(title, preview):
    print("\n=== %s ===" % title)
    print("read plan:")
    for step in preview.read_plan:
        print("  %s with-defaults=%s -> %s" % (
            step.datastore, step.with_defaults, step.reason))
    print("summary:", preview.summary)
    for result in preview.results:
        print("  %s: %s / %s" % (
            result.rule.path, result.classification, result.decision))
        print("    read: %s" % result.read_reason)
        if result.datastore:
            print("    change target %s: %s" % (
                result.datastore, result.datastore_reason))
        if result.proposal:
            print("    propose %s %s=%s" % (
                result.proposal.operation,
                result.proposal.path,
                result.proposal.desired))
        if result.note:
            print("    note: %s" % result.note)
    if preview.missing_reads:
        print("missing reads:", [step.with_defaults for step in preview.missing_reads])


def device_a():
    """Advertises report-all-tagged: one read separates defaults."""
    caps = [
        "urn:ietf:params:netconf:capability:with-defaults:1.0"
        "?basic-mode=explicit&also-supported=report-all-tagged",
        "urn:ietf:params:netconf:capability:candidate:1.0",
    ]
    snapshot = Snapshot(
        "running",
        _data(
            "<system><ssh>"
            '<enabled wd:default="true">true</enabled>'
            '<max-sessions wd:default="true">4</max-sessions>'
            "</ssh>"
            '<logging><console wd:default="false">true</console></logging>'
            "</system>",
            tagged=True,
        ),
        "report-all-tagged",
    )
    return preview_baseline(BASELINE, caps, [snapshot])


def device_b():
    """Advertises explicit + report-all but no tagged read.

    The plan needs two reads on the same datastore; report-all minus explicit
    identifies the device default.
    """
    caps = [
        "urn:ietf:params:netconf:capability:with-defaults:1.0"
        "?basic-mode=explicit&also-supported=report-all",
        "urn:ietf:params:netconf:capability:writable-running:1.0",
    ]
    explicit = Snapshot(
        "running",
        _data(
            "<system><ssh>"
            "<max-sessions>8</max-sessions>"
            "</ssh>"
            "<logging><console>false</console></logging>"
            "</system>"
        ),
        "explicit",
    )
    report_all = Snapshot(
        "running",
        _data(
            "<system><ssh>"
            "<enabled>true</enabled>"
            "<max-sessions>8</max-sessions>"
            "</ssh>"
            "<logging><console>false</console></logging>"
            "</system>"
        ),
        "report-all",
    )
    return preview_baseline(BASELINE, caps, [explicit, report_all])


def insufficient_evidence():
    """A device that only advertises explicit reads, with no snapshot."""
    caps = [
        "urn:ietf:params:netconf:capability:with-defaults:1.0"
        "?basic-mode=explicit",
    ]
    return preview_baseline(BASELINE, caps)


if __name__ == "__main__":
    show("Device A: report-all-tagged, candidate", device_a())
    show("Device B: explicit + report-all, writable-running", device_b())
    show("Device C: explicit only, no captured data", insufficient_evidence())
