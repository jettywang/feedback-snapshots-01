```{caution}
This API is not finalised, and may change in a patch version.
```

# `installer.patchproof`

```{eval-rst}
.. automodule:: installer.patchproof
```

## Patch coverage proof

A hotfix wheel can be copied into several deployment directories.
`installer.patchproof` answers, for one fix input and one already-deployed
directory kept as separate inputs:

- which objects the approved fix places -- copied wheel members **and**
  generated entry-point scripts (plus the generated `RECORD`) -- and whether
  the deployed files already contain the approved bytes;
- which files are superseded leftovers (attested by an old `RECORD`) and which
  have no traceable origin (`unclaimed`), so they can be reviewed for cleanup
  without being automatically attributed to the new package.

The planned objects are computed by driving the real
:func:`installer.install` entry with a capturing destination, so the proof
covers exactly the members and scripts an installation would write.

## Example

```python
import sys
from installer.patchproof import audit_coverage, apply_patch_with_proof

scheme_dict = {
    "purelib": "/srv/app/lib/python3.12/site-packages",
    "platlib": "/srv/app/lib/python3.12/site-packages",
    "scripts": "/srv/app/bin",
    "headers": "/srv/app/include/python3.12/app",
    "data": "/srv/app",
}
fix = "hotpatch-1.1.0-py3-none-any.whl"

# Read-only check of an existing deployment against the approved fix.
report = audit_coverage(
    fix,
    scheme_dict,
    interpreter=sys.executable,
    script_kind="posix",
    deployment_root="/srv/app",
)
print(report.render_text())
print(report.to_json())

# Or apply the fix through the real installer: old RECORDs are archived under
# proof_dir/records first, then the replacement install runs and the JSON,
# Markdown and cleanup-CSV proof is written under proof_dir.
proof = apply_patch_with_proof(
    fix,
    scheme_dict,
    proof_dir="/var/log/hotpatch/patch-proof",
    interpreter=sys.executable,
    script_kind="posix",
    deployment_root="/srv/app",
)
assert proof.is_fully_covered
```

The end-to-end scenario (old deployment, complete replacement, one retained
old script as a control, and unexplained legacy files) is reproduced by
`tools/patch_coverage_demo.py`.

## Command line

```console
$ python -m installer.patchproof --fix hotpatch-1.1.0-py3-none-any.whl \
    --prefix /srv/app
```

The command exits with status `1` when stale or missing objects remain, so it
can gate a deployment verification; `--apply` performs the replacement with
old-record preservation and writes the proof artifacts.

## Reference

```{eval-rst}
.. autofunction:: installer.patchproof.plan_patch_objects

.. autofunction:: installer.patchproof.audit_coverage

.. autofunction:: installer.patchproof.apply_patch_with_proof

.. autofunction:: installer.patchproof.discover_records

.. autofunction:: installer.patchproof.archive_records

.. autoclass:: installer.patchproof.CoverageReport()
    :special-members: __init__
    :members:

.. autoclass:: installer.patchproof.CoverageItem()
    :special-members: __init__
    :members:

.. autoclass:: installer.patchproof.PlannedObject()
    :special-members: __init__
    :members:

.. autoclass:: installer.patchproof.LegacyEntry()
    :special-members: __init__
    :members:

.. autoclass:: installer.patchproof.RecordInfo()
    :special-members: __init__
    :members:

.. autoclass:: installer.patchproof.PreservedRecord()
    :special-members: __init__
    :members:

.. autoclass:: installer.patchproof.CoverageStatus
    :members:

.. autoclass:: installer.patchproof.ObjectKind
    :members:

.. autoclass:: installer.patchproof.LegacyClassification
    :members:
```
