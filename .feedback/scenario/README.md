# Dual-database session cutover scenario

This scenario drives `django.contrib.sessions.backends.dual_db` against two
independent PostgreSQL instances (`LAB_OLD_*` and `LAB_NEW_*`) inside the
batch's Linux lab. It covers the rotation race the prompt describes:

* an active session is rotated to a new key;
* a slow request that already read the old state tries to save it later;
* a short-lived session expires exactly at its boundary;
* both stores run under concurrent load, then one side is removed to model a
  rollback.

Run it from the repository root:

```sh
python3 .feedback/lab.py --peers 2 -- python .feedback/scenario/session_cutover.py --rounds 300
```

Each peer gets its own container and shares the two PostgreSQL servers. The
script exits non-zero unless every correctness check holds, and prints
`LAB_CUTOVER_OK` with latency evidence and the P99 ratio against a single-store
baseline measured in the same run. The stable (post-cutover) phase must stay
within 125% of that baseline.

The scenario also asserts that no invalid identifiers survive once both stores
are stable: every retired key must still resolve to a live replacement.
