# check-jsonschema local `$ref` diagnostic evidence

Generated from tracer JSONL by `summarize.py`. A reference counts as
**evaluated** only when a `validate`-phase `ref.eval.enter` event exists;
a constraint file counts as **read** only when a physical `open.ok` /
`ref.read.ok` event names it. Presence on disk is not participation.

## Reference rule files (same basename, different directories)

| directory | embedded title | on-disk sha256 (first 16) |
| --- | --- | --- |
| `rules/alpha/constraint.json` | ALPHA-RULE-FILE | `548aed9d319361cb` |
| `rules/beta/constraint.json` | BETA-RULE-FILE | `fbcf94a1568d1cc6` |
| `rules/gamma/constraint.json` | GAMMA-RULE-FILE | `0cd98417993d8a84` |

## run-01-baseline — Baseline: two alpha instances + one beta instance, one process

- process exit code: **0**
- validate-phase `$ref` evaluations: 5
- physical constraint opens: `{'alpha/constraint.json': 1, 'beta/constraint.json': 1}`
- open failures: `{}`
- evaluated references (observational): `['alpha/constraint.json', 'beta/constraint.json']`
- references NOT evaluated (unentered branches): `['gamma/constraint.json']`
- reporter stdout:
  ```
  ok -- validation done
  ```

| instance | branch decisions | `$ref` entered | ResourceCache | physical reads / errors |
| --- | --- | --- | --- | --- |
| alpha-1.json | condition_valid=True -> then; condition_valid=False -> none; condition_valid=False -> none | ../rules/alpha/constraint.json, ../rules/alpha/constraint.json | alpha/constraint.json:MISS; alpha/constraint.json:HIT | reads=alpha/constraint.json sha256=3160f753f99e4c98; errors=none |
| alpha-2.json | condition_valid=True -> then; condition_valid=False -> none; condition_valid=False -> none | ../rules/alpha/constraint.json, ../rules/alpha/constraint.json | alpha/constraint.json:HIT; alpha/constraint.json:HIT | reads=—; errors=none |
| beta-1.json | condition_valid=False -> none; condition_valid=True -> then; condition_valid=False -> none | ../rules/beta/constraint.json | beta/constraint.json:MISS | reads=beta/constraint.json sha256=ada171b524c01736; errors=none |

## run-02-rerun-cold — Same command again: fresh process, cold caches

- process exit code: **0**
- validate-phase `$ref` evaluations: 5
- physical constraint opens: `{'alpha/constraint.json': 1, 'beta/constraint.json': 1}`
- open failures: `{}`
- evaluated references (observational): `['alpha/constraint.json', 'beta/constraint.json']`
- references NOT evaluated (unentered branches): `['gamma/constraint.json']`
- reporter stdout:
  ```
  ok -- validation done
  ```

| instance | branch decisions | `$ref` entered | ResourceCache | physical reads / errors |
| --- | --- | --- | --- | --- |
| alpha-1.json | condition_valid=True -> then; condition_valid=False -> none; condition_valid=False -> none | ../rules/alpha/constraint.json, ../rules/alpha/constraint.json | alpha/constraint.json:MISS; alpha/constraint.json:HIT | reads=alpha/constraint.json sha256=3160f753f99e4c98; errors=none |
| alpha-2.json | condition_valid=True -> then; condition_valid=False -> none; condition_valid=False -> none | ../rules/alpha/constraint.json, ../rules/alpha/constraint.json | alpha/constraint.json:HIT; alpha/constraint.json:HIT | reads=—; errors=none |
| beta-1.json | condition_valid=False -> none; condition_valid=True -> then; condition_valid=False -> none | ../rules/beta/constraint.json | beta/constraint.json:MISS | reads=beta/constraint.json sha256=ada171b524c01736; errors=none |

## run-03-normal-failure — Normal validation failure (report shows rule location only)

- process exit code: **1**
- validate-phase `$ref` evaluations: 1
- physical constraint opens: `{'beta/constraint.json': 1}`
- open failures: `{}`
- evaluated references (observational): `['beta/constraint.json']`
- references NOT evaluated (unentered branches): `['alpha/constraint.json', 'gamma/constraint.json']`
- reporter stdout:
  ```
  Schema validation errors were encountered.
    /Users/apple/Documents/用户反馈项目/run-control/launch-20261204-0000/jobs/58392/workspace/diagnostics/ref-trace-lab/fixtures/instances/beta-bad.json::$.quota: 3 is less than the minimum of 10
  ```
- non-zero exit after normal validation completed (`_Exit: 1`); per-instance result was still reported

| instance | branch decisions | `$ref` entered | ResourceCache | physical reads / errors |
| --- | --- | --- | --- | --- |
| beta-bad.json | condition_valid=False -> none; condition_valid=True -> then; condition_valid=False -> none | ../rules/beta/constraint.json | beta/constraint.json:MISS | reads=beta/constraint.json sha256=ada171b524c01736; errors=none |

## run-04-entered-ref-unreadable — Entered beta reference made unreadable (chmod 000)

- process exit code: **1**
- validate-phase `$ref` evaluations: 1
- physical constraint opens: `{}`
- open failures: `{'beta/constraint.json': 1}`
- evaluated references (observational): `['beta/constraint.json']`
- references NOT evaluated (unentered branches): `['alpha/constraint.json', 'gamma/constraint.json']`
- reporter stderr (head):
  ```
  Failure resolving $ref within schema
  
  Traceback (most recent call last):
    File "/Users/apple/Documents/用户反馈项目/run-control/launch-20261204-0000/jobs/58392/workspace/.venv/lib/python3.12/site-packages/referencing/_core.py", line 428, in get_or_retrieve
      resource = registry._retrieve(uri)
                 ^^^^^^^^^^^^^^^^^^^^^^^
    File "/Users/apple/Documents/用户反馈项目/run-control/launch-20261204-0000/jobs/58392/workspace/src/check_jsonschema/schema_loader/resolver.py", line 86, in retrieve_reference
      parsed_object = get_local_file(full_uri)
  ```
- validation stopped during the instance-validation phase at `$ref` `../rules/beta/constraint.json` with `Unresolvable` (cause `Unretrievable`); check-jsonschema then raised `_Exit(1)` before reporting any result

| instance | branch decisions | `$ref` entered | ResourceCache | physical reads / errors |
| --- | --- | --- | --- | --- |
| beta-1.json | condition_valid=False -> none; condition_valid=True -> then | ../rules/beta/constraint.json | beta/constraint.json:MISS | reads=—; errors=beta/constraint.json -> PermissionError (errno 13); ../rules/beta/constraint.json -> Unretrievable (cause PermissionError); ../rules/beta/constraint.json -> Unresolvable (cause Unretrievable) |

## run-05-unentered-ref-ignored — Gamma unreadable on disk but never entered

- process exit code: **0**
- validate-phase `$ref` evaluations: 3
- physical constraint opens: `{'alpha/constraint.json': 1, 'beta/constraint.json': 1}`
- open failures: `{}`
- evaluated references (observational): `['alpha/constraint.json', 'beta/constraint.json']`
- references NOT evaluated (unentered branches): `['gamma/constraint.json']`
- reporter stdout:
  ```
  ok -- validation done
  ```

| instance | branch decisions | `$ref` entered | ResourceCache | physical reads / errors |
| --- | --- | --- | --- | --- |
| alpha-1.json | condition_valid=True -> then; condition_valid=False -> none; condition_valid=False -> none | ../rules/alpha/constraint.json, ../rules/alpha/constraint.json | alpha/constraint.json:MISS; alpha/constraint.json:HIT | reads=alpha/constraint.json sha256=3160f753f99e4c98; errors=none |
| beta-1.json | condition_valid=False -> none; condition_valid=True -> then; condition_valid=False -> none | ../rules/beta/constraint.json | beta/constraint.json:MISS | reads=beta/constraint.json sha256=ada171b524c01736; errors=none |

## run-06a-gamma-readable — Control: gamma branch entered with readable file

- process exit code: **0**
- validate-phase `$ref` evaluations: 1
- physical constraint opens: `{'gamma/constraint.json': 1}`
- open failures: `{}`
- evaluated references (observational): `['gamma/constraint.json']`
- references NOT evaluated (unentered branches): `['alpha/constraint.json', 'beta/constraint.json']`
- reporter stdout:
  ```
  ok -- validation done
  ```

| instance | branch decisions | `$ref` entered | ResourceCache | physical reads / errors |
| --- | --- | --- | --- | --- |
| gamma-1.json | condition_valid=False -> none; condition_valid=False -> none; condition_valid=True -> then | ../rules/gamma/constraint.json | gamma/constraint.json:MISS | reads=gamma/constraint.json sha256=706966de9abc625a; errors=none |

## run-06b-gamma-unreadable — Control: gamma branch entered with unreadable file

- process exit code: **1**
- validate-phase `$ref` evaluations: 1
- physical constraint opens: `{}`
- open failures: `{'gamma/constraint.json': 1}`
- evaluated references (observational): `['gamma/constraint.json']`
- references NOT evaluated (unentered branches): `['alpha/constraint.json', 'beta/constraint.json']`
- reporter stderr (head):
  ```
  Failure resolving $ref within schema
  
  Traceback (most recent call last):
    File "/Users/apple/Documents/用户反馈项目/run-control/launch-20261204-0000/jobs/58392/workspace/.venv/lib/python3.12/site-packages/referencing/_core.py", line 428, in get_or_retrieve
      resource = registry._retrieve(uri)
                 ^^^^^^^^^^^^^^^^^^^^^^^
    File "/Users/apple/Documents/用户反馈项目/run-control/launch-20261204-0000/jobs/58392/workspace/src/check_jsonschema/schema_loader/resolver.py", line 86, in retrieve_reference
      parsed_object = get_local_file(full_uri)
  ```
- validation stopped during the instance-validation phase at `$ref` `../rules/gamma/constraint.json` with `Unresolvable` (cause `Unretrievable`); check-jsonschema then raised `_Exit(1)` before reporting any result

| instance | branch decisions | `$ref` entered | ResourceCache | physical reads / errors |
| --- | --- | --- | --- | --- |
| gamma-1.json | condition_valid=False -> none; condition_valid=False -> none; condition_valid=True -> then | ../rules/gamma/constraint.json | gamma/constraint.json:MISS | reads=—; errors=gamma/constraint.json -> PermissionError (errno 13); ../rules/gamma/constraint.json -> Unretrievable (cause PermissionError); ../rules/gamma/constraint.json -> Unresolvable (cause Unretrievable) |
