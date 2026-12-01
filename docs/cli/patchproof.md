# `python -m installer.patchproof`

Patch coverage proof for a hotfix wheel against an already-deployed prefix.
It plans the fix's copied members and generated scripts through the real
installer entry, compares them with the files on disk, reconciles the
deployment's `RECORD` files and lists superseded or unclaimed entries for
cleanup review.

```{argparse}
:module: installer.patchproof
:func: _get_parser
:prog: python -m installer.patchproof
```

See [`installer.patchproof`](../api/patchproof.md) for the library API and the
report format.
