# Byproduct Retention

Build commands often print temporary business data, credentials, or internal
paths. By default, `in-toto-run --record-streams` stores the complete stdout
and stderr in link metadata, and duplicates them to the terminal. A byproduct
retention policy lets you constrain both destinations to an allowlist while
keeping exit status and verifiable stream digests.

## Policy Format

Pass `--byproduct-policy <file>` to `in-toto-run`, or `byproduct_policy=` to
`in_toto.runlib.in_toto_run`. The API also accepts the policy as a dictionary
or a `ByproductRetentionPolicy` instance.

```json
{
  "stdout": ["build: .*", "release: .*"],
  "stderr": ["build: .*", "error: .*"],
  "retain": ["return-value"],
  "digest-algorithm": "sha256"
}
```

- `stdout` and `stderr` are lists of Python regular expressions. A line is
  retained only if the whole line matches at least one expression for its
  stream. Unmatched lines are discarded.
- `retain` lists extra byproduct keys to copy verbatim. It defaults to
  `["return-value"]`; the exit status is always retained regardless.
- `digest-algorithm` selects the hash for stream digests (default `sha256`).
- Unknown fields are rejected so that typos fail loudly.

## What Is Recorded

For each of stdout and stderr the link contains:

| Field | Meaning |
| --- | --- |
| `<stream>` | Retained (allowlisted) text only |
| `<stream>-digest` | Digest of the complete raw stream |
| `<stream>-retained-digest` | Digest of the retained text |
| `<stream>-bytes`, `<stream>-retained-bytes` | Byte counts |
| `<stream>-lines`, `<stream>-retained-lines`, `<stream>-suppressed-lines` | Line counts |

`return-value` is copied from the command unchanged. `byproduct-policy-digest`
identifies the applied policy.

The raw stream digest lets a reviewer compare the signed record with a build
log retained elsewhere. Because the digest covers the raw bytes, it is only
useful as a cross-check; it does not make the suppressed content available in
the attestation.

The same policy filters the public log while the command runs: only allowlisted
lines are written to the terminal. This is independent of the signed record,
and both destinations should be checked separately.

## Timing and Failures

- Streams are filtered line by line. A partial line is held until its newline
  arrives, so a disallowed line cannot leak through buffering.
- If the command times out, no new byproduct record is written. Any output that
  was already allowlisted may have reached the terminal; disallowed output is
  still withheld.
- A non-zero exit status is recorded and returned by the `in-toto-run` CLI.
  The link is still signed and written.
- When a policy is passed, streams are recorded even if `--record-streams` is
  omitted.

## Example

See [`demo/byproducts`](https://github.com/in-toto/in-toto/tree/develop/demo/byproducts)
for a local command, a policy, and a checker that re-runs the command and
compares raw and retained digests plus the exit status.
