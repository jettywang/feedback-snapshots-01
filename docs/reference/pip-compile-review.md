# pip-compile-review

```{program-output} pip-compile-review --help

```

`pip-compile-review` renders a release-review view from one or more JSON traces
written by `pip-compile --review-trace`. It reports the lock file text and the
effective scope of every declaration separately, and names the entry point
behind each shared constraint.

See {doc}`../how-to/review-release-scope` for the workflow.
