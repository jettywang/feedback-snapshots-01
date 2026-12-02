# `installer.approval`

```{caution}
This API is new and may change in a patch version.
```

The approval layer audits which installation write facts are actually proven,
across destination backends that may either write to real storage or only
save a deployment plan. It observes the existing `installer.destinations.WheelDestination`
protocol, records the state of the
plan / write / final-record stages for every target the interface reports,
and independently verifies landing when the backend exposes storage.

The destination protocol itself stays implementable by deployers: any
`WheelDestination` works with [`ApprovalAuditor`](#installer.approval.ApprovalAuditor),
and landing verification is an optional capability. A backend without an
inspector (for example a plan-only backend) yields `unknown` landing state and
its targets are withheld from approval rather than approved on the strength
of identical `RecordEntry` reports.

A runnable two-backend comparison (real filesystem double vs. plan-only
double, same manifest, different landing states) lives in
`tools/approval_review_demo.py` and is covered by `tests/test_approval.py`.

```{eval-rst}
.. automodule:: installer.approval

.. autoclass:: installer.approval.ApprovalAuditor
    :members:

.. autoclass:: installer.approval.AuditedDestination
    :members:

.. autoclass:: installer.approval.ApprovalReport
    :members:

.. autoclass:: installer.approval.ApprovalComparison
    :members:

.. autoclass:: installer.approval.TargetEvidence
    :members:

.. autoclass:: installer.approval.FilesystemLandingInspector
    :members:

.. autoclass:: installer.approval.PlanDestination
    :members:
```
